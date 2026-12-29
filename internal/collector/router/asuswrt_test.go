package router

import (
	"slices"
	"strings"
	"testing"

	"github.com/Bestbow35/rackward/internal/model"
)

func TestParseAsusWRT(t *testing.T) {
	s, err := ParseAsusWRT("home", load(t, "asuswrt/synthetic-388"))
	if err != nil {
		t.Fatal(err)
	}
	r := device(s, "router")
	if r == nil || r.Kind != model.KindRouter || r.Vendor != "ASUSTek" || r.Model != "RT-AX58U" || r.OS != "AsusWRT" ||
		r.OSVersion != "388.13_0" || r.Name != "rt-edge-01" || r.MayBeGuest || r.MgmtIP != "10.0.0.1" {
		t.Fatalf("router = %+v", r)
	}

	for name, want := range map[string]struct {
		kind  model.InterfaceKind
		label string
		up    bool
		speed int
	}{
		"eth0": {model.IfEthernet, "", true, 1000},
		"eth1": {model.IfEthernet, "", true, 100},
		"eth2": {model.IfEthernet, "", false, 0},
		"eth3": {model.IfEthernet, "", false, 0},
		"eth4": {model.IfEthernet, "WAN", true, 1000},
		"eth5": {model.IfWireless, "2.4 GHz", true, 0},
		"eth6": {model.IfWireless, "5 GHz", true, 0},
		"br0":  {model.IfBridge, "LAN", true, 0},
	} {
		i := iface(s, "router", name)
		if i == nil || i.Kind != want.kind || i.Label != want.label || i.OperUp != want.up || i.SpeedMbps != want.speed {
			t.Errorf("%s = %+v, want %+v", name, i, want)
		}
	}

	var fdb []string
	for _, e := range s.FDB {
		fdb = append(fdb, e.Port+" "+e.MAC)
	}
	slices.Sort(fdb)
	if want := []string{"eth0 02:00:00:00:01:01", "eth1 02:00:00:00:01:02", "eth1 02:00:00:00:01:03"}; !slices.Equal(fdb, want) {
		t.Errorf("fdb = %v, want %v", fdb, want)
	}

	var clients []string
	for _, d := range s.Devices {
		if d.Kind == model.KindClient {
			clients = append(clients, d.Key+" "+d.Name+" "+d.MgmtIP)
		}
	}
	slices.Sort(clients)
	want := []string{
		"client:02:00:00:00:01:01 desk-pc 10.0.0.11",
		"client:02:00:00:00:01:02  10.0.0.12",
		"client:02:00:00:00:02:01 phone-01 10.0.0.21",
		"client:02:00:00:00:02:02  ",
	}
	if !slices.Equal(clients, want) {
		t.Errorf("clients = %q, want %q", clients, want)
	}

	if len(s.WiFi) != 1 || s.WiFi[0].DeviceKey != "router" {
		t.Fatalf("wifi = %+v", s.WiFi)
	}
	ap := s.WiFi[0]
	if len(ap.Radios) != 2 || ap.Radios[0].Band != "2.4" || ap.Radios[0].Channel != 2 || ap.Radios[0].Clients != 1 ||
		ap.Radios[1].Band != "5" || ap.Radios[1].Channel != 36 {
		t.Errorf("radios = %+v", ap.Radios)
	}
	if len(ap.Clients) != 2 || ap.Clients[0].SignalDBm != -61 || ap.Clients[0].Band != "2.4" ||
		ap.Clients[0].DeviceKey != "client:02:00:00:00:02:01" || ap.Clients[1].SignalDBm != -55 {
		t.Errorf("wifi clients = %+v", ap.Clients)
	}

	if len(s.Routers) != 1 {
		t.Fatalf("routers = %+v", s.Routers)
	}
	nets := s.Routers[0].Networks
	if len(nets) != 2 || nets[0].Role != model.RoleWAN || nets[0].Gateway != "10.9.0.1" || nets[1].Role != model.RoleLAN ||
		nets[1].CIDR != "10.0.0.0/24" || nets[1].DHCPStart != "10.0.0.2" || nets[1].DHCPEnd != "10.0.0.254" {
		t.Errorf("networks = %+v", nets)
	}
	if len(s.Routers[0].Leases) != 3 {
		t.Errorf("leases = %+v", s.Routers[0].Leases)
	}
	if len(s.Health) != 1 || s.Health[0].Kind != model.HealthGateway || s.Health[0].Status != model.HealthOK {
		t.Errorf("health = %+v", s.Health)
	}
}

func TestParseAsusWRTGatewayDown(t *testing.T) {
	raw := load(t, "asuswrt/synthetic-388")
	raw[AsusNVRAM] = []byte(strings.Replace(string(raw[AsusNVRAM]), "wan0_state_t=2", "wan0_state_t=4", 1))
	s, err := ParseAsusWRT("home", raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Health) != 1 || s.Health[0].Status != model.HealthDegraded {
		t.Errorf("health = %+v", s.Health)
	}
}

// A bridge member that isn't one of the router's ports (guest Wi-Fi, a VPN tap)
// says nothing about a cable.
func TestParseAsusWRTOtherBridgeMembers(t *testing.T) {
	raw := load(t, "asuswrt/synthetic-388")
	raw[AsusShowSTP] = []byte(string(raw[AsusShowSTP]) + "\nwl0.1 (7)\n")
	raw[AsusShowMACs] = []byte(string(raw[AsusShowMACs]) + "  7\t02:00:00:00:07:01\tno\t\t   1.00\n")
	s, err := ParseAsusWRT("home", raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range s.FDB {
		if e.Port == "wl0.1" {
			t.Errorf("fdb = %+v", e)
		}
	}
}

// eth0-eth4 report one MAC: a neighbour that sees it can't tell which port it
// is, so no port may claim it.
func TestParseAsusWRTSharedMAC(t *testing.T) {
	s, err := ParseAsusWRT("home", load(t, "asuswrt/synthetic-388"))
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range s.Interfaces {
		if i.DeviceKey == "router" && i.MAC == "02:00:00:00:00:01" {
			t.Errorf("%s claims the shared MAC", i.Name)
		}
	}
	if r := device(s, "router"); !slices.Contains(r.MACs, "02:00:00:00:00:01") || !slices.Contains(r.MACs, "02:00:00:00:00:02") {
		t.Errorf("router MACs = %v", r.MACs)
	}
}
