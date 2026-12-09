package vpnstate

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"vpn-protector/internal/config"
)

var params = ParamsFrom(config.Default())

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func ip(s string) netip.Addr    { return netip.MustParseAddr(s) }

func up(i int, name, kind string) Link {
	return Link{Index: i, Name: name, Kind: kind, AdminUp: true, LowerUp: true, OperState: "up"}
}
func tun(i int, name string) Link {
	return Link{Index: i, Name: name, Kind: "tuntap", AdminUp: true, LowerUp: true, OperState: "unknown"}
}
func r4(table int, dst string, gw string, link, metric int) Route {
	r := Route{Family: 4, Table: table, Type: RouteTypeUnicast, Dst: pfx(dst), LinkIndex: link, Metric: metric}
	if gw != "" {
		r.Gateway = ip(gw)
	}
	return r
}

// kubuntuOutline mirrors the developer machine: new Outline client with a
// low-metric default route, Wi-Fi uplink, stale outline-tun0, Tailscale
// without exit node, Docker bridges.
func kubuntuOutline() Snapshot {
	return Snapshot{
		Links: []Link{
			{Index: 1, Name: "lo", Kind: "device", AdminUp: true, LowerUp: true, OperState: "unknown"},
			{Index: 2, Name: "enp0s31f6", Kind: "device", AdminUp: true, OperState: "down"},
			up(3, "wlp0s20f3", "device"),
			{Index: 5, Name: "outline-tun0", Kind: "tuntap", AdminUp: true, OperState: "down"},
			tun(6, "tailscale0"),
			up(7, "docker0", "bridge"),
			up(8, "br-939831d78043", "bridge"),
			tun(15, "outline0"),
		},
		Routes: []Route{
			r4(TableMain, "0.0.0.0/0", "", 15, 50),
			r4(TableMain, "0.0.0.0/0", "192.168.10.1", 3, 600),
			r4(TableMain, "10.0.85.2/32", "", 5, 0),
			r4(TableMain, "46.22.223.102/32", "192.168.10.1", 3, 50),
			r4(TableMain, "172.17.0.0/16", "", 7, 0),
			r4(TableMain, "192.168.10.0/24", "", 3, 600),
			r4(52, "100.100.100.100/32", "", 6, 0),
			r4(52, "100.64.0.0/10", "", 6, 0),
			{Family: 4, Table: 52, Type: 9 /* RTN_THROW */, Dst: pfx("192.168.0.0/16")},
			r4(TableLocal, "127.0.0.0/8", "", 1, 0),
		},
		Probes: []Probe{
			{Family: 4, Target: ip("1.1.1.1"), LinkIndex: 15, Src: ip("10.111.222.1")},
			{Family: 6, Target: ip("2606:4700:4700::1111"), Err: "network is unreachable"},
		},
		NM: NMInfo{Available: true, State: "connected-global", Conns: []NMConn{
			{ID: "HomeWiFi", Type: "802-11-wireless", State: "activated", Devices: []string{"wlp0s20f3"}, Default4: true},
		}},
	}
}

func TestAnalyzeDeveloperMachine(t *testing.T) {
	st := Analyze(kubuntuOutline(), params)

	if !st.VPNActive {
		t.Fatal("Outline with default route must count as active VPN")
	}
	want := map[string]bool{"outline0": true, "outline-tun0": false, "tailscale0": false}
	if len(st.VPNs) != len(want) {
		t.Fatalf("VPNs = %+v", st.VPNs)
	}
	for _, v := range st.VPNs {
		if a, ok := want[v.Name]; !ok || v.Active != a {
			t.Errorf("VPN %s active=%v want %v (%+v)", v.Name, v.Active, a, v)
		}
	}
	// sorted by name: outline-tun0, outline0, tailscale0
	if st.VPNs[0].Name != "outline-tun0" || st.VPNs[0].Up {
		t.Errorf("outline-tun0 must be first and down: %+v", st.VPNs[0])
	}
	if got := st.VPNs[1].DefaultTables; !reflect.DeepEqual(got, []int{TableMain}) {
		t.Errorf("outline0 default tables = %v", got)
	}
	if st.Uplink4 == nil || st.Uplink4.Name != "wlp0s20f3" || st.Uplink4.Gateway != ip("192.168.10.1") || st.Uplink4.Metric != 600 {
		t.Errorf("uplink4 = %+v", st.Uplink4)
	}
	if st.Uplink6 != nil {
		t.Errorf("uplink6 = %+v, want nil", st.Uplink6)
	}
	if st.Egress4 == nil || st.Egress4.Name != "outline0" || !st.Egress4.ViaVPN {
		t.Errorf("egress4 = %+v", st.Egress4)
	}
	if st.Egress6 != nil {
		t.Errorf("egress6 = %+v", st.Egress6)
	}
	if len(st.Warnings) != 0 {
		t.Errorf("unexpected warnings: %v", st.Warnings)
	}
	if !reflect.DeepEqual(st, Analyze(kubuntuOutline(), params)) {
		t.Error("Analyze must be deterministic")
	}
}

func TestOutlineDisconnected(t *testing.T) {
	s := kubuntuOutline()
	s.Links[len(s.Links)-1].LowerUp = false // outline0 loses carrier...
	s.Routes = slices.DeleteFunc(s.Routes, func(r Route) bool { return r.LinkIndex == 15 })
	s.Probes[0] = Probe{Family: 4, Target: ip("1.1.1.1"), LinkIndex: 3, Gateway: ip("192.168.10.1")}

	st := Analyze(s, params)
	if st.VPNActive {
		t.Fatal("no VPN must be active")
	}
	if st.Egress4 == nil || st.Egress4.ViaVPN || st.Egress4.Name != "wlp0s20f3" {
		t.Errorf("egress4 = %+v", st.Egress4)
	}
	if len(st.Warnings) != 0 {
		t.Errorf("unexpected warnings: %v", st.Warnings)
	}
}

func TestTailscaleExitNode(t *testing.T) {
	s := kubuntuOutline()
	s.Routes = slices.DeleteFunc(s.Routes, func(r Route) bool { return r.LinkIndex == 15 })
	s.Routes = append(s.Routes, r4(52, "0.0.0.0/0", "", 6, 0))
	s.Probes[0] = Probe{Family: 4, Target: ip("1.1.1.1"), LinkIndex: 6}
	st := Analyze(s, params)
	var ts VPN
	for _, v := range st.VPNs {
		if v.Name == "tailscale0" {
			ts = v
		}
	}
	if !st.VPNActive || !ts.Active || !reflect.DeepEqual(ts.DefaultTables, []int{52}) {
		t.Fatalf("tailscale exit node not detected: %+v", ts)
	}
}

func TestWireGuardViaNM(t *testing.T) {
	s := Snapshot{
		Links: []Link{
			up(2, "eth0", "device"),
			{Index: 9, Name: "corp", Kind: "wireguard", AdminUp: true, OperState: "unknown", LowerUp: true},
			{Index: 10, Name: "office", Kind: "tuntap", AdminUp: true, OperState: "unknown", LowerUp: true},
		},
		Routes: []Route{
			r4(TableMain, "0.0.0.0/0", "10.0.0.1", 2, 100),
			r4(51820, "0.0.0.0/0", "", 9, 0),
			r4(TableMain, "10.20.0.0/16", "", 10, 0),
			{Family: 6, Table: TableMain, Type: RouteTypeUnicast, Dst: pfx("::/0"), Gateway: ip("fe80::1"), LinkIndex: 2, Metric: 100},
			{Family: 6, Table: TableMain, Type: RouteTypeUnicast, Dst: pfx("2000::/4"), LinkIndex: 10},
		},
		NM: NMInfo{Available: true, Conns: []NMConn{
			{ID: "Corp WG", Type: "wireguard", State: "activated", Devices: []string{"corp"}},
			{ID: "Office", Type: "vpn", VPN: true, State: "activated", Devices: []string{"eth0"}},
		}},
	}
	st := Analyze(s, params)
	if len(st.VPNs) != 1 || st.VPNs[0].Name != "corp" || !st.VPNs[0].Active || st.VPNs[0].NMName != "Corp WG" {
		t.Fatalf("VPNs = %+v", st.VPNs)
	}
	// "office" doesn't match patterns and NM plugin VPN devices point at the
	// parent: it must not be mistaken for a VPN, and eth0 stays the uplink.
	if st.Uplink4 == nil || st.Uplink4.Name != "eth0" || st.Uplink6 == nil || st.Uplink6.Gateway != ip("fe80::1") {
		t.Errorf("uplinks = %+v %+v", st.Uplink4, st.Uplink6)
	}
	if len(st.NM.VPNConnections) != 2 {
		t.Errorf("NM VPN connections = %v", st.NM.VPNConnections)
	}
}

func TestUplinkSelection(t *testing.T) {
	s := Snapshot{
		Links: []Link{up(2, "eth0", "device"), up(3, "wlan0", "device"), up(4, "docker0", "bridge"), {Index: 5, Name: "usb0", Kind: "device", AdminUp: true, OperState: "down"}},
		Routes: []Route{
			r4(TableMain, "0.0.0.0/0", "192.168.1.1", 3, 600),
			r4(TableMain, "0.0.0.0/0", "10.0.0.1", 2, 100),
			r4(TableMain, "0.0.0.0/0", "172.17.0.2", 4, 1),   // ignored interface
			r4(TableMain, "0.0.0.0/0", "192.168.42.1", 5, 0), // link down
			r4(100, "0.0.0.0/0", "10.9.9.9", 3, 0),           // not main
		},
	}
	st := Analyze(s, params)
	if st.Uplink4 == nil || st.Uplink4.Name != "eth0" {
		t.Fatalf("uplink4 = %+v", st.Uplink4)
	}
	s.Links[0].OperState = "down"
	if st = Analyze(s, params); st.Uplink4 == nil || st.Uplink4.Name != "wlan0" {
		t.Fatalf("failover uplink4 = %+v", st.Uplink4)
	}
}

func TestWarnings(t *testing.T) {
	s := Snapshot{
		Links:  []Link{up(2, "eth0", "device"), tun(7, "mystery0"), {Index: 9, Name: "wg-split", Kind: "wireguard", AdminUp: true, LowerUp: true, OperState: "unknown"}},
		Probes: []Probe{{Family: 4, Target: ip("1.1.1.1"), LinkIndex: 7}},
	}
	w := strings.Join(Analyze(s, params).Warnings, "\n")
	for _, want := range []string{"no physical uplink", "wg-split is up but has no default route", "leaves via mystery0"} {
		if !strings.Contains(w, want) {
			t.Errorf("warnings missing %q:\n%s", want, w)
		}
	}
}

func TestDefaultish(t *testing.T) {
	for p, want := range map[string]bool{
		"0.0.0.0/0": true, "0.0.0.0/1": true, "128.0.0.0/1": true, "1.0.0.0/8": false,
		"::/0": true, "::/1": true, "8000::/1": true, "2000::/3": true, "2000::/4": true, "3000::/4": true,
		"fc00::/7": false, "2001:db8::/32": false,
	} {
		if defaultish(pfx(p)) != want {
			t.Errorf("defaultish(%s) != %v", p, want)
		}
	}
	if defaultish(netip.Prefix{}) {
		t.Error("invalid prefix is not default-ish")
	}
}
