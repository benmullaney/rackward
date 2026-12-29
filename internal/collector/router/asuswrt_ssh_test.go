package router

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Bestbow35/rackward/internal/collector"
	"github.com/Bestbow35/rackward/internal/config"
)

// fakeAsus is an SSH server that answers exec requests from the fixture.
type fakeAsus struct {
	addr, hostKey, clientKey string

	mu    sync.Mutex
	cmds  []string
	auths int
	// reply overrides an answer; ok=false is a non-zero exit, hang never answers.
	reply func(cmd string) (out string, ok, hang, handled bool)
}

func (f *fakeAsus) commands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.cmds)
}

func newKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, string(pem.EncodeToMemory(block))
}

func fixtureAnswer(raw collector.Raw, cmd string) (string, bool) {
	perRadio := func(file, ifname string) []string {
		for _, l := range strings.Split(string(raw[file]), "\n") {
			if f := strings.Fields(l); len(f) > 1 && f[0] == ifname {
				return f[1:]
			}
		}
		return nil
	}
	f := strings.Fields(cmd)
	switch {
	case cmd == asusCmdNVRAM:
		return string(raw[AsusNVRAM]), true
	case cmd == asusCmdNet:
		return string(raw[AsusNet]), true
	case cmd == asusCmdShowMACs:
		return string(raw[AsusShowMACs]), true
	case cmd == asusCmdShowSTP:
		return string(raw[AsusShowSTP]), true
	case cmd == asusCmdARP:
		return string(raw[AsusARP]), true
	case cmd == asusCmdLeases:
		return string(raw[AsusLeases]), true
	case len(f) == 4 && f[3] == "assoclist":
		if x := perRadio(AsusAssoc, f[2]); x != nil {
			return "assoclist " + strings.ToUpper(x[0]) + "\n", true
		}
		return "", true
	case len(f) == 4 && f[3] == "channel":
		return "current mac channel\t" + perRadio(AsusChannel, f[2])[0] + "\ntarget channel\t1\n", true
	case len(f) == 5 && f[3] == "rssi":
		return perRadio(AsusRSSI, f[2])[1] + "\n", true
	}
	return "", false
}

func startAsus(t *testing.T) *fakeAsus {
	t.Helper()
	host, _ := newKey(t)
	_, clientPEM := newKey(t)
	f := &fakeAsus{hostKey: string(ssh.MarshalAuthorizedKey(host.PublicKey())), clientKey: clientPEM}
	raw := load(t, "asuswrt/synthetic-388")
	sc := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
		f.mu.Lock()
		f.auths++
		f.mu.Unlock()
		return nil, nil
	}}
	sc.AddHostKey(host)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	f.addr = l.Addr().String()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(c, sc)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, creqs, err := nc.Accept()
					if err != nil {
						return
					}
					go func() {
						for r := range creqs {
							if r.Type != "exec" {
								_ = r.Reply(false, nil)
								continue
							}
							cmd := string(r.Payload[4:])
							f.mu.Lock()
							f.cmds = append(f.cmds, cmd)
							reply := f.reply
							f.mu.Unlock()
							_ = r.Reply(true, nil)
							out, ok := fixtureAnswer(raw, cmd)
							if reply != nil {
								if o, k, hang, handled := reply(cmd); handled {
									if hang {
										return
									}
									out, ok = o, k
								}
							}
							_, _ = ch.Write([]byte(out))
							status := make([]byte, 4)
							if !ok {
								binary.BigEndian.PutUint32(status, 1)
							}
							_, _ = ch.SendRequest("exit-status", false, status)
							_ = ch.Close()
						}
					}()
				}
			}()
		}
	}()
	return f
}

func (f *fakeAsus) collector(t *testing.T, hostKey string) *AsusWRT {
	t.Helper()
	c, err := NewAsusWRT(config.AsusWRT{Common: config.Common{Name: "home", Enabled: true, URL: "ssh://" + f.addr},
		Username: "admin", PrivateKey: f.clientKey, HostKey: hostKey}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAsusWRTFetch(t *testing.T) {
	f := startAsus(t)
	s, err := f.collector(t, f.hostKey).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(s.FDB) != 3 || len(s.WiFi) != 1 || len(s.WiFi[0].Clients) != 2 || s.WiFi[0].Clients[0].SignalDBm != -61 ||
		s.WiFi[0].Radios[1].Channel != 36 || len(s.Warnings) != 0 {
		t.Errorf("snapshot: fdb %v, wifi %+v, warnings %v", s.FDB, s.WiFi, s.Warnings)
	}
	perRadio := regexp.MustCompile(`^wl -i eth[56] (assoclist|channel|rssi 02:00:00:00:02:0[12])$`)
	fixed := []string{asusCmdNVRAM, asusCmdNet, asusCmdShowMACs, asusCmdShowSTP, asusCmdARP, asusCmdLeases}
	for _, c := range f.commands() {
		if !slices.Contains(fixed, c) && !perRadio.MatchString(c) {
			t.Errorf("unlisted command: %q", c)
		}
	}
	if strings.Contains(asusCmdNVRAM, "show") || strings.Contains(asusCmdNVRAM, "passw") {
		t.Errorf("nvram read asks for too much: %q", asusCmdNVRAM)
	}
}

func TestAsusWRTHostKey(t *testing.T) {
	f := startAsus(t)
	other, _ := newKey(t)
	_, err := f.collector(t, string(ssh.MarshalAuthorizedKey(other.PublicKey()))).Collect(context.Background())
	if err == nil || !strings.Contains(err.Error(), "host_key") {
		t.Fatalf("err = %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.auths != 0 || len(f.cmds) != 0 {
		t.Errorf("logged in anyway: %d auths, %v", f.auths, f.cmds)
	}
}

func TestAsusWRTNoInjection(t *testing.T) {
	f := startAsus(t)
	f.reply = func(cmd string) (string, bool, bool, bool) {
		if strings.HasSuffix(cmd, "assoclist") {
			return "assoclist x;reboot\nassoclist ;reboot\n", true, false, true
		}
		if cmd == asusCmdNVRAM {
			raw := load(t, "asuswrt/synthetic-388")
			return strings.Replace(string(raw[AsusNVRAM]), "wl_ifnames=eth5 eth6", "wl_ifnames=eth5 $(reboot)", 1), true, false, true
		}
		return "", false, false, false
	}
	if _, err := f.collector(t, f.hostKey).Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.commands() {
		if strings.Contains(c, "reboot") {
			t.Errorf("router output reached a command: %q", c)
		}
	}
}

func TestAsusWRTParts(t *testing.T) {
	f := startAsus(t)
	fail := func(match string) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.reply = func(cmd string) (string, bool, bool, bool) { return "", false, false, strings.Contains(cmd, match) }
	}
	fail("wl -i eth6")
	s, err := f.collector(t, f.hostKey).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(s.Warnings, "\n"); !strings.Contains(w, "eth6") || strings.Contains(w, "eth5") {
		t.Errorf("warnings = %v", s.Warnings)
	}
	for _, need := range []string{"nvram get", "/sys/class/net"} {
		fail(need)
		if _, err := f.collector(t, f.hostKey).Collect(context.Background()); err == nil {
			t.Errorf("a failed %q read must fail the run", need)
		}
	}
}

func TestAsusWRTHang(t *testing.T) {
	f := startAsus(t)
	f.reply = func(cmd string) (string, bool, bool, bool) { return "", false, true, cmd == asusCmdARP }
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	if _, err := f.collector(t, f.hostKey).Collect(ctx); err == nil || time.Since(start) > 5*time.Second {
		t.Errorf("err = %v after %s", err, time.Since(start))
	}
}
