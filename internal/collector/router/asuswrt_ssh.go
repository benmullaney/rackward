package router

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Bestbow35/rackward/internal/collector"
	"github.com/Bestbow35/rackward/internal/config"
)

// The only commands sent to an AsusWRT router, all reads. The key Rackward
// holds could do anything there (Asus has no read-only account), so nothing
// else may be added that writes, and nothing from the config or the router's
// answers goes into a command unchecked.
const (
	asusCmdNVRAM = `for k in productid buildno extendno lan_hostname lan_hwaddr lan_ipaddr lan_netmask dhcp_start dhcp_end ` +
		`wan0_ifname wan0_ipaddr wan0_netmask wan0_gateway wan0_state_t lan_ifnames wl_ifnames wl0_nband wl1_nband wl2_nband; ` +
		`do echo "$k=$(nvram get $k)"; done`
	asusCmdNet = `for i in /sys/class/net/br0 /sys/class/net/eth*; do ` +
		`echo "${i##*/} $(cat $i/address) $(cat $i/operstate) $(cat $i/speed 2>/dev/null)"; done`
	asusCmdShowMACs = "brctl showmacs br0"
	asusCmdShowSTP  = "brctl showstp br0"
	asusCmdARP      = "cat /proc/net/arp"
	asusCmdLeases   = "cat /var/lib/misc/dnsmasq.leases"
)

const asusTimeout = 30 * time.Second // one whole read

var (
	asusIfName = regexp.MustCompile(`^[a-z0-9.]{1,15}$`)
	asusMAC    = regexp.MustCompile(`^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$`)
)

// AsusWRT reads one Asus router over SSH.
type AsusWRT struct {
	common
	addr    string // host:port
	user    string
	signer  ssh.Signer
	hostKey ssh.PublicKey
	now     func() time.Time
}

// NewAsusWRT builds the collector from its config entry.
func NewAsusWRT(c config.AsusWRT, _ *slog.Logger) (*AsusWRT, error) {
	u, err := url.Parse(c.URL)
	if err != nil || u.Scheme != "ssh" || u.Hostname() == "" {
		return nil, fmt.Errorf("url must be ssh://host, got %q", c.URL)
	}
	signer, err := config.ParseSSHKey(c.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("private_key: %w (a key without a passphrase)", err)
	}
	pub, err := config.ParseSSHHostKey(c.HostKey)
	if err != nil {
		return nil, fmt.Errorf("host_key: %w", err)
	}
	port := u.Port()
	if port == "" {
		port = "22"
	}
	return &AsusWRT{common: common{name: c.Name, kind: KindAsusWRT, host: u.Hostname()},
		addr: net.JoinHostPort(u.Hostname(), port), user: c.Username, signer: signer, hostKey: pub, now: time.Now}, nil
}

// Collect implements collector.Collector.
func (c *AsusWRT) Collect(ctx context.Context) (*collector.Snapshot, error) {
	raw, err := c.Fetch(ctx)
	if err != nil {
		return nil, err
	}
	return c.Parse(raw)
}

// Parse implements collector.Fetcher.
func (c *AsusWRT) Parse(raw collector.Raw) (*collector.Snapshot, error) {
	return ParseAsusWRT(c.name, raw)
}

// Fetch logs in once and runs each read. What the router is and its ports are
// required; any other part that fails goes in _missing.txt.
func (c *AsusWRT) Fetch(ctx context.Context) (collector.Raw, error) {
	ctx, cancel := context.WithTimeout(ctx, asusTimeout)
	defer cancel()
	client, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = client.Close() }()
	// Closing the connection ends a command that never answers.
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()

	run := func(cmd string) (string, error) {
		s, err := client.NewSession()
		if err != nil {
			return "", err
		}
		defer func() { _ = s.Close() }()
		out, err := s.Output(cmd)
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return string(out), err
	}

	raw := collector.Raw{}
	var missing []string
	for _, x := range []struct{ file, cmd, part string }{{AsusNVRAM, asusCmdNVRAM, "identity"}, {AsusNet, asusCmdNet, "ports"}} {
		out, err := run(x.cmd)
		if err != nil {
			return nil, fmt.Errorf("asuswrt: %s: %w", x.part, err)
		}
		raw[x.file] = []byte(out)
	}
	part := func(file, cmd, name string) {
		out, err := run(cmd)
		if err != nil {
			missing = append(missing, name+": "+err.Error())
			return
		}
		raw[file] = []byte(out)
	}
	part(AsusShowMACs, asusCmdShowMACs, "mac table")
	part(AsusShowSTP, asusCmdShowSTP, "bridge ports")
	part(AsusARP, asusCmdARP, "arp table")
	part(AsusLeases, asusCmdLeases, "dhcp leases")

	var assoc, rssi, channel strings.Builder
	for _, r := range asusRadios(raw[AsusNVRAM]) {
		out, err := run("wl -i " + r + " assoclist")
		if err != nil {
			missing = append(missing, "wi-fi clients on "+r+": "+err.Error())
			continue
		}
		for _, f := range fieldLines([]byte(out), 2) {
			if len(f) != 2 || f[0] != "assoclist" || !asusMAC.MatchString(f[1]) {
				continue
			}
			mac := strings.ToLower(f[1])
			assoc.WriteString(r + " " + mac + "\n")
			if out, err := run("wl -i " + r + " rssi " + mac); err == nil { // it may just have left
				if n, err := strconv.Atoi(strings.TrimSpace(out)); err == nil {
					rssi.WriteString(r + " " + mac + " " + strconv.Itoa(n) + "\n")
				}
			}
		}
		out, err = run("wl -i " + r + " channel")
		if err != nil {
			missing = append(missing, "channel of "+r+": "+err.Error())
			continue
		}
		for _, l := range strings.Split(out, "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(l), "current mac channel"); ok {
				channel.WriteString(r + " " + strings.TrimSpace(v) + "\n")
			}
		}
	}
	if ctx.Err() != nil {
		return nil, fmt.Errorf("asuswrt: %w", ctx.Err())
	}
	raw[AsusAssoc], raw[AsusRSSI], raw[AsusChannel] = []byte(assoc.String()), []byte(rssi.String()), []byte(channel.String())
	stamp(raw, c.host, c.now(), missing)
	return raw, nil
}

// asusRadios are the radios' interface names, those fit for a command line.
func asusRadios(nvram []byte) []string {
	var out []string
	for _, l := range strings.Split(string(nvram), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "wl_ifnames="); ok {
			for _, r := range strings.Fields(v) {
				if asusIfName.MatchString(r) {
					out = append(out, r)
				}
			}
		}
	}
	return out
}

func (c *AsusWRT) dial(ctx context.Context) (*ssh.Client, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", c.addr)
	if err != nil {
		return nil, fmt.Errorf("asuswrt: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	algos := []string{c.hostKey.Type()}
	if c.hostKey.Type() == ssh.KeyAlgoRSA {
		algos = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	fixed := ssh.FixedHostKey(c.hostKey) // pinned: no trust on first use
	mismatch := false
	cc, chans, reqs, err := ssh.NewClientConn(conn, c.addr, &ssh.ClientConfig{
		User: c.user,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(c.signer)},
		HostKeyCallback: func(host string, remote net.Addr, key ssh.PublicKey) error {
			err := fixed(host, remote, key)
			mismatch = err != nil
			return err
		},
		HostKeyAlgorithms: algos,
	})
	if err != nil {
		_ = conn.Close()
		if mismatch {
			return nil, errors.New("asuswrt: the router's key is not the pinned host_key: nothing was sent")
		}
		return nil, fmt.Errorf("asuswrt: ssh: %w", err)
	}
	return ssh.NewClient(cc, chans, reqs), nil
}
