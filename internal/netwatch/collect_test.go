package netwatch

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestCollectLive reads the real host state (unprivileged).
func TestCollectLive(t *testing.T) {
	s, err := (&Collector{}).Collect(context.Background())
	if err != nil {
		t.Skipf("netlink unavailable: %v", err)
	}
	var lo bool
	for _, l := range s.Links {
		lo = lo || (l.Name == "lo" && l.AdminUp)
	}
	if !lo {
		t.Errorf("loopback not found in %+v", s.Links)
	}
	var local bool
	for _, r := range s.Routes {
		local = local || r.Table == 255
		if !r.Dst.IsValid() {
			t.Errorf("route without destination: %+v", r)
		}
	}
	if !local {
		t.Error("routes of non-main tables (local) were not collected")
	}
	if len(s.Probes) != 2 {
		t.Errorf("probes = %+v", s.Probes)
	}
}

func TestConvertRoute(t *testing.T) {
	_, dst, _ := net.ParseCIDR("10.1.0.0/16")
	got := convertRoute(netlink.FAMILY_V4, netlink.Route{Dst: dst, Table: 100, Type: unix.RTN_UNICAST, Priority: 5,
		MultiPath: []*netlink.NexthopInfo{{LinkIndex: 2, Gw: net.ParseIP("192.168.1.1")}, {LinkIndex: 3, Gw: net.ParseIP("10.0.0.1")}}})
	if len(got) != 2 || got[1].LinkIndex != 3 || got[1].Gateway != netip.MustParseAddr("10.0.0.1") || got[0].Dst.String() != "10.1.0.0/16" || got[0].Metric != 5 {
		t.Fatalf("multipath conversion: %+v", got)
	}
	def := convertRoute(netlink.FAMILY_V6, netlink.Route{LinkIndex: 4, Table: 254})
	if def[0].Dst.String() != "::/0" || def[0].Family != 6 {
		t.Fatalf("default v6: %+v", def)
	}
	// IPv4 gateways arrive as 16-byte slices; they must be unmapped.
	v4 := convertRoute(netlink.FAMILY_V4, netlink.Route{LinkIndex: 4, Gw: net.ParseIP("192.168.10.1")})
	if !v4[0].Gateway.Is4() || v4[0].Dst.String() != "0.0.0.0/0" {
		t.Fatalf("v4 gateway: %+v", v4)
	}
}
