package routing

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"vpn-protector/internal/vpnstate"
)

var opts = Options{Mark: 0x1, Table: 100, Priority: 100, IPv6: true, RPFilter: true}

func TestDesiredRules(t *testing.T) {
	r := desiredRules(opts, netlink.FAMILY_V4)
	if len(r) != 2 {
		t.Fatal(r)
	}
	if r[0].Priority != 99 || r[0].Table != unix.RT_TABLE_MAIN || r[0].SuppressPrefixlen != 1 || r[0].Mark != 1 || *r[0].Mask != 0xffffffff {
		t.Errorf("suppress rule = %+v", r[0])
	}
	if r[1].Priority != 100 || r[1].Table != 100 || r[1].SuppressPrefixlen != -1 || r[1].Protocol != Proto {
		t.Errorf("table rule = %+v", r[1])
	}
	if v6 := desiredRules(opts, netlink.FAMILY_V6); v6[0].SuppressPrefixlen != 4 || v6[1].Family != netlink.FAMILY_V6 {
		t.Errorf("v6 rules = %+v", v6)
	}
	if !sameRule(r[1], desiredRules(opts, netlink.FAMILY_V4)[1]) || sameRule(r[0], r[1]) {
		t.Error("sameRule")
	}
}

func TestDesiredRoutes(t *testing.T) {
	if desiredRoutes(opts, netlink.FAMILY_V4, nil) != nil {
		t.Fatal("no uplink must mean no route")
	}
	r := desiredRoutes(opts, netlink.FAMILY_V4, &vpnstate.Uplink{Name: "wlp0s20f3", Index: 3, Gateway: netip.MustParseAddr("192.168.10.1")})
	if len(r) != 1 || r[0].Table != 100 || r[0].Dst.String() != "0.0.0.0/0" || r[0].Gw.String() != "192.168.10.1" || r[0].LinkIndex != 3 || r[0].Flags&int(netlink.FLAG_ONLINK) == 0 {
		t.Fatalf("route = %+v", r)
	}
	ppp := desiredRoutes(opts, netlink.FAMILY_V6, &vpnstate.Uplink{Name: "ppp0", Index: 9})
	if ppp[0].Gw != nil || ppp[0].Scope != netlink.SCOPE_LINK || ppp[0].Dst.String() != "::/0" {
		t.Fatalf("device route = %+v", ppp[0])
	}
}

func fakeSys(t *testing.T, all string, devs map[string]string) ProcSysctl {
	root := t.TempDir()
	write := func(key, v string) {
		p := filepath.Join(root, key)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("net/ipv4/conf/all/rp_filter", all)
	for d, v := range devs {
		write(rpKey(d), v)
	}
	return ProcSysctl{Root: root}
}

func TestRPFilter(t *testing.T) {
	cases := []struct {
		all, dev, want string
		changed        bool
	}{
		{"1", "1", "2", true},
		{"1", "0", "2", true}, // effective max(1,0)=1 -> strict
		{"0", "1", "2", true},
		{"2", "1", "1", false}, // effective already loose
		{"0", "0", "0", false}, // off
		{"1", "2", "2", false},
	}
	for _, c := range cases {
		sys := fakeSys(t, c.all, map[string]string{"wlan0": c.dev, "eth0": "1"})
		m := New(nil, sys, opts, nil)
		if err := m.syncRPFilter("wlan0"); err != nil {
			t.Fatal(err)
		}
		got, _ := sys.Get(rpKey("wlan0"))
		if got != c.want || (len(m.rp) == 1) != c.changed {
			t.Errorf("all=%s dev=%s: got %s changed=%v", c.all, c.dev, got, len(m.rp) == 1)
		}
		// Uplink switches to eth0: wlan0 is restored, eth0 loosened.
		if err := m.syncRPFilter("eth0"); err != nil {
			t.Fatal(err)
		}
		if got, _ := sys.Get(rpKey("wlan0")); got != c.dev {
			t.Errorf("all=%s: wlan0 not restored: %s", c.all, got)
		}
		// Close restores everything.
		if err := m.syncRPFilter(""); err != nil {
			t.Fatal(err)
		}
		if got, _ := sys.Get(rpKey("eth0")); got != "1" || len(m.rp) != 0 {
			t.Errorf("all=%s: eth0 not restored: %s", c.all, got)
		}
	}
	// A device that vanished (USB tethering unplugged) must not block restore.
	sys := fakeSys(t, "1", map[string]string{"usb0": "1"})
	m := New(nil, sys, opts, nil)
	_ = m.syncRPFilter("usb0")
	os.RemoveAll(filepath.Join(sys.Root, "net/ipv4/conf/usb0"))
	if err := m.syncRPFilter(""); err != nil || len(m.rp) != 0 {
		t.Fatalf("restore of vanished device: %v %v", err, m.rp)
	}
}
