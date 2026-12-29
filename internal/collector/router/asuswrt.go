package router

import (
	"cmp"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/Bestbow35/rackward/internal/collector"
	"github.com/Bestbow35/rackward/internal/model"
)

// KindAsusWRT is an Asus router on AsusWRT / AsusWRT-Merlin, read over SSH (decision 0177).
const KindAsusWRT = "asuswrt"

// AsusWRT raw files: the text each read printed.
const (
	AsusNVRAM    = "nvram.txt"    // "key=value" per line, only the keys asked for
	AsusNet      = "net.txt"      // "<if> <mac> <operstate> [speed]"
	AsusShowMACs = "showmacs.txt" // brctl showmacs br0
	AsusShowSTP  = "showstp.txt"  // brctl showstp br0: port number to interface
	AsusAssoc    = "assoc.txt"    // "<if> <mac>"
	AsusRSSI     = "rssi.txt"     // "<if> <mac> <dbm>"
	AsusChannel  = "channel.txt"  // "<if> <channel>"
	AsusARP      = "arp.txt"      // /proc/net/arp
	AsusLeases   = "leases.txt"   // dnsmasq's: "<expiry> <mac> <ip> <name> <clientid>"
)

const asusBridge = "br0"

// ParseAsusWRT turns a router's answers into its snapshot.
func ParseAsusWRT(name string, raw collector.Raw) (*collector.Snapshot, error) {
	nv := map[string]string{}
	for _, l := range strings.Split(string(raw[AsusNVRAM]), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			nv[k] = v
		}
	}
	if nv["productid"] == "" {
		return nil, errors.New("asuswrt: the router didn't say what it is")
	}
	if len(raw[AsusNet]) == 0 {
		return nil, errors.New("asuswrt: no port list")
	}
	_, at, _ := readStamp(raw)

	in := &info{Hostname: clean(nv["lan_hostname"]), Vendor: "ASUSTek", Model: nv["productid"], OS: "AsusWRT",
		OSVersion: nv["buildno"] + "_" + nv["extendno"]}

	radios := strings.Fields(nv["wl_ifnames"])
	bands := map[string]string{} // radio interface → "2.4" | "5"
	for i, r := range radios {
		switch nv["wl"+strconv.Itoa(i)+"_nband"] {
		case "1":
			bands[r] = "5"
		case "2":
			bands[r] = "2.4"
		case "4":
			bands[r] = "6"
		}
	}
	lan := strings.Fields(nv["lan_ifnames"])
	wan := nv["wan0_ifname"]

	up := map[string]bool{}
	for _, f := range fieldLines(raw[AsusNet], 3) {
		ifname := f[0]
		p := port{Name: ifname, MAC: f[1], Kind: model.IfEthernet, Up: f[2] == "up"}
		up[ifname] = p.Up
		if slices.Contains(lan, ifname) {
			p.Parent = asusBridge
		}
		switch {
		case ifname == asusBridge:
			p.Kind, p.Label = model.IfBridge, "LAN"
			p.Addrs = []string{withMask(nv["lan_ipaddr"], nv["lan_netmask"])}
		case slices.Contains(radios, ifname):
			p.Kind = model.IfWireless
			if bands[ifname] != "" {
				p.Label = bands[ifname] + " GHz"
			}
		default:
			if ifname == wan {
				p.Label = "WAN"
				p.Addrs = []string{withMask(nv["wan0_ipaddr"], nv["wan0_netmask"])}
			}
			if len(f) > 3 && p.Up { // a down port reads -1 or nothing
				n, _ := strconv.Atoi(f[3])
				p.SpeedMbps = max(n, 0)
			}
		}
		in.Ports = append(in.Ports, p)
	}

	// Hosts: the ARP entries on the LAN bridge, then who is on the radios.
	for _, f := range fieldLines(raw[AsusARP], 6) {
		if f[5] == asusBridge && f[2] != "0x0" {
			in.Neighbors = append(in.Neighbors, collector.Seen{IP: f[0], MAC: f[3]})
		}
	}
	assoc := fieldLines(raw[AsusAssoc], 2)
	for _, f := range assoc {
		in.Neighbors = append(in.Neighbors, collector.Seen{MAC: f[1], Connected: true})
	}

	for _, f := range fieldLines(raw[AsusLeases], 4) {
		// The expiry is on the router's clock, which counts from no fixed point here: left out.
		in.Leases = append(in.Leases, model.Lease{Network: "LAN", MAC: string(model.MustMAC(f[1])), IP: f[2], Hostname: clean(f[3])})
	}

	lanAddr := withMask(nv["lan_ipaddr"], nv["lan_netmask"])
	in.Networks = append(in.Networks, model.Network{Name: "LAN", Interface: asusBridge, Role: model.RoleLAN,
		Address: addrOf(lanAddr), CIDR: cidrOf(lanAddr), Up: up[asusBridge],
		DHCPStart: nv["dhcp_start"], DHCPEnd: nv["dhcp_end"]})
	if wan != "" {
		a := withMask(nv["wan0_ipaddr"], nv["wan0_netmask"])
		connected := nv["wan0_state_t"] == "2"
		in.Networks = append(in.Networks, model.Network{Name: "WAN", Interface: wan, Role: model.RoleWAN,
			Address: addrOf(a), CIDR: cidrOf(a), Gateway: nv["wan0_gateway"], Up: connected})
		if nv["wan0_state_t"] != "" {
			g := gateway{Name: "WAN", Interface: wan, Address: nv["wan0_gateway"], Status: model.HealthOK}
			if !connected {
				g.Status, g.Reason = model.HealthDegraded, "not connected"
			}
			in.Gateways, in.GatewaysRead = []gateway{g}, true
		}
	}

	snap := build(name, KindAsusWRT, raw, in)
	if !at.IsZero() {
		snap.CollectedAt = at
	}
	for i := range snap.Devices {
		if d := &snap.Devices[i]; d.Key == deviceKey {
			d.MayBeGuest = false // hardware, never a VM
			d.MgmtIP = cmp.Or(nv["lan_ipaddr"], d.MgmtIP)
		}
	}
	asusSharedMACs(snap, raw)
	asusFDB(snap, radios, wan, raw)
	asusWiFi(snap, raw, radios, bands, assoc)
	snap.Sort()
	return snap, nil
}

// asusSharedMACs takes a MAC that several ports report off all of them: the
// router keeps it, but a neighbour that sees it can't tell which port it is.
func asusSharedMACs(snap *collector.Snapshot, raw collector.Raw) {
	count := map[string]int{}
	for _, f := range fieldLines(raw[AsusNet], 3) {
		count[model.MustMAC(f[1])]++
	}
	for i := range snap.Interfaces {
		if x := &snap.Interfaces[i]; x.DeviceKey == deviceKey && count[model.MustMAC(x.MAC)] > 1 {
			x.MAC = ""
		}
	}
}

// asusFDB is the bridge's MAC table for the wired ports: what was learned on
// a radio is Wi-Fi, not a cable.
func asusFDB(snap *collector.Snapshot, radios []string, wan string, raw collector.Raw) {
	wired := map[string]bool{} // the router's own sockets: not guest Wi-Fi or a VPN tap on the bridge
	for _, i := range snap.Interfaces {
		if i.DeviceKey == deviceKey && i.Kind == model.IfEthernet && i.Name != wan && !slices.Contains(radios, i.Name) {
			wired[i.Name] = true
		}
	}
	ifOf := map[string]string{} // bridge port number → interface
	for _, l := range strings.Split(string(raw[AsusShowSTP]), "\n") {
		if f := strings.Fields(l); len(f) == 2 && !strings.HasPrefix(l, " ") && strings.HasPrefix(f[1], "(") {
			ifOf[strings.Trim(f[1], "()")] = f[0]
		}
	}
	for _, f := range fieldLines(raw[AsusShowMACs], 3) {
		p, mac := ifOf[f[0]], string(model.MustMAC(f[1]))
		if f[2] != "no" || !wired[p] || mac == "" {
			continue
		}
		snap.FDB = append(snap.FDB, model.FDBEntry{DeviceKey: deviceKey, Port: p, MAC: mac, Source: KindAsusWRT})
	}
}

// asusWiFi is the router as an access point: its radios and who is on them.
func asusWiFi(snap *collector.Snapshot, raw collector.Raw, radios []string, bands map[string]string, assoc [][]string) {
	if len(radios) == 0 {
		return
	}
	channel := map[string]int{}
	for _, f := range fieldLines(raw[AsusChannel], 2) {
		channel[f[0]], _ = strconv.Atoi(f[1])
	}
	signal := map[string]int{} // "<if> <mac>" → dBm
	for _, f := range fieldLines(raw[AsusRSSI], 3) {
		n, _ := strconv.Atoi(f[2])
		signal[f[0]+" "+string(model.MustMAC(f[1]))] = min(n, 0)
	}
	ap := model.WiFiAP{DeviceKey: deviceKey, Source: snap.Collector, Radios: []model.WiFiRadio{}, Clients: []model.WiFiClient{}}
	for _, r := range radios {
		radio := model.WiFiRadio{Band: bands[r], Name: r, Channel: channel[r]}
		for _, f := range assoc {
			mac := string(model.MustMAC(f[1]))
			if f[0] != r || mac == "" {
				continue
			}
			radio.Clients++
			ap.Clients = append(ap.Clients, model.WiFiClient{DeviceKey: "client:" + mac, MAC: mac, Band: bands[r],
				Channel: channel[r], SignalDBm: signal[r+" "+mac]})
		}
		ap.Radios = append(ap.Radios, radio)
	}
	slices.SortFunc(ap.Clients, func(a, b model.WiFiClient) int { return strings.Compare(a.MAC, b.MAC) })
	snap.WiFi = append(snap.WiFi, ap)
}

// fieldLines splits text into the lines that have at least n fields.
func fieldLines(b []byte, n int) [][]string {
	var out [][]string
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) >= n {
			out = append(out, f)
		}
	}
	return out
}
