//go:build integration

package integration

import (
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"

	"vpn-protector/internal/config"
	"vpn-protector/internal/firewall"
	"vpn-protector/internal/routing"
	"vpn-protector/internal/rules"
	"vpn-protector/internal/vpnstate"
)

var testLog = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))

func labConfig(t *testing.T) *config.Config {
	t.Helper()
	c := config.Default()
	c.Rules = nil
	for _, r := range []struct {
		v string
		a config.Action
	}{
		{"203.0.113.0/24", config.ActionDirect}, {"2001:db8:200::/48", config.ActionDirect},
		{"192.0.2.0/24", config.ActionVPN}, {"2001:db8:300::/48", config.ActionVPN},
	} {
		c.Rules = append(c.Rules, config.Rule{Type: config.RuleCIDR, Value: r.v, Action: r.a, Enabled: true})
	}
	must(t, c.Normalize())
	return c
}

type stack struct {
	l   *lab
	cfg *config.Config
	fw  *firewall.Firewall
	rt  *routing.Manager
}

func newStack(t *testing.T, l *lab, cfg *config.Config) *stack {
	t.Helper()
	fw, err := firewall.New(nftables.WithNetNSFd(int(l.host)))
	must(t, err)
	rt := routing.New(l.hh, l.sys, routing.Options{
		Mark: cfg.Routing.FwMark, Table: cfg.Routing.Table, Priority: cfg.Routing.RulePriority,
		IPv6: true, RPFilter: true,
	}, testLog)
	s := &stack{l: l, cfg: cfg, fw: fw, rt: rt}
	t.Cleanup(func() { _ = fw.Close(); _ = rt.Close() })
	return s
}

func (s *stack) apply(mutate func(*config.Config)) {
	c := s.cfg.Clone()
	if mutate != nil {
		mutate(c)
	}
	must(s.l.t, s.fw.Apply(firewall.SpecFrom(c, rules.Compile(c))))
}

func (s *stack) sync() vpnstate.State {
	st := s.l.state(vpnstate.ParamsFrom(s.cfg))
	must(s.l.t, s.rt.Apply(st.Uplink4, st.Uplink6))
	return st
}

// expect maps target name -> "isp", "vpn" or "blocked".
type expect map[string]string

func (l *lab) check(phase string, want expect) {
	l.t.Helper()
	for _, tg := range allTargets {
		for _, a := range []netip.Addr{tg.v4, tg.v6} {
			l.expectResult(fmt.Sprintf("%s: %s %s", phase, tg.name, a), l.send(a), want[tg.name])
		}
	}
}

func (l *lab) expectResult(what string, r result, want string) {
	l.t.Helper()
	if want == "blocked" {
		if !r.Blocked {
			l.t.Errorf("%s: want blocked, got %s", what, r)
		}
		return
	}
	if r.Blocked || r.Tag != want {
		l.t.Errorf("%s: want via %s, got %s", what, want, r)
		return
	}
	// Source address the server saw: masquerade must have rewritten direct
	// traffic to the uplink address.
	src := netip.MustParseAddr(r.Src)
	ok := (want == "isp" && (src == hostPhys4 || src == hostPhys6)) || (want == "vpn" && (src == hostVPN4 || src == hostVPN6))
	if !ok {
		l.t.Errorf("%s: arrived via %s with wrong source %s", what, want, src)
	}
}

func TestSplitTunnel(t *testing.T) {
	requireRoot(t)
	l := newLab(t)
	s := newStack(t, l, labConfig(t))

	l.vpnUp()
	st := s.sync()
	if !st.VPNActive || st.Uplink4 == nil || st.Uplink4.Name != "eth0" || st.Uplink4.Gateway != ispGw4 ||
		st.Uplink6 == nil || st.Uplink6.Gateway != ispGw6 {
		t.Fatalf("detection in lab: %+v", st)
	}
	s.apply(nil)
	must(t, s.fw.AddAddrs(rules.Direct, []netip.Addr{tDNSDirect.v4, tDNSDirect.v6}))
	must(t, s.fw.AddAddrs(rules.VPN, []netip.Addr{tDNSVPN.v4, tDNSVPN.v6}))

	l.check("vpn-default, VPN up", expect{"unmatched": "vpn", "dns-direct": "isp", "net-direct": "isp", "dns-vpn": "vpn", "net-vpn": "vpn"})

	l.vpnDown()
	if st := s.sync(); st.VPNActive {
		t.Fatal("VPN still detected after routes were removed")
	}
	l.check("vpn-default, VPN down", expect{"unmatched": "isp", "dns-direct": "isp", "net-direct": "isp", "dns-vpn": "blocked", "net-vpn": "blocked"})

	l.vpnUp()
	s.sync()
	// Rebuilding the table must keep the DNS-learned addresses.
	s.apply(func(c *config.Config) { c.Mode = config.ModeDirectDefault })
	l.check("direct-default, VPN up", expect{"unmatched": "isp", "dns-direct": "isp", "net-direct": "isp", "dns-vpn": "vpn", "net-vpn": "vpn"})

	s.apply(func(c *config.Config) { c.Enabled = false })
	l.check("disabled, VPN up", expect{"unmatched": "vpn", "dns-direct": "vpn", "net-direct": "vpn", "dns-vpn": "vpn", "net-vpn": "vpn"})
	l.vpnDown()
	s.sync()
	l.check("disabled, VPN down", expect{"unmatched": "isp", "dns-direct": "isp", "net-direct": "isp", "dns-vpn": "blocked", "net-vpn": "blocked"})

	// Removing a learned address takes effect for new connections.
	l.vpnUp()
	s.sync()
	s.apply(nil)
	must(t, s.fw.DelAddrs(rules.Direct, []netip.Addr{tDNSDirect.v4}))
	l.expectResult("after DelAddrs", l.send(tDNSDirect.v4), "vpn")
}

func TestAppRules(t *testing.T) {
	requireRoot(t)
	l := newLab(t)
	s := newStack(t, l, labConfig(t))
	l.vpnUp()
	s.sync()
	s.apply(nil)
	must(t, s.fw.AddAddrs(rules.Direct, []netip.Addr{tDNSDirect.v4}))
	must(t, s.fw.AddAddrs(rules.VPN, []netip.Addr{tDNSVPN.v4}))

	base := fmt.Sprintf("vpnprot-itest-%d", os.Getpid())
	vpnApp, vpnID, _ := newCgroup(t, base+"/vpnapp")
	directApp, directID, _ := newCgroup(t, base+"/directapp")
	must(t, s.fw.AddCgroups(rules.VPN, []uint64{vpnID}))
	must(t, s.fw.AddCgroups(rules.Direct, []uint64{directID}))

	// VPN up.
	l.expectResult("VPN-only app to direct destination", l.sendFromCgroup(vpnApp, tDNSDirect.v4), "vpn")
	l.expectResult("direct app to VPN destination", l.sendFromCgroup(directApp, tDNSVPN.v4), "isp")
	l.expectResult("direct app to unmatched", l.sendFromCgroup(directApp, tUnmatched.v6), "isp")
	l.expectResult("ordinary process to unmatched", l.send(tUnmatched.v4), "vpn")

	// VPN down: the kill switch.
	l.vpnDown()
	s.sync()
	l.expectResult("VPN-only app, VPN down", l.sendFromCgroup(vpnApp, tUnmatched.v4), "blocked")
	l.expectResult("VPN-only app, VPN down, IPv6", l.sendFromCgroup(vpnApp, tUnmatched.v6), "blocked")
	l.expectResult("VPN-only app to direct destination, VPN down", l.sendFromCgroup(vpnApp, tDNSDirect.v4), "blocked")
	if r := l.sendFromCgroup(vpnApp, ispGw4); r.Blocked || r.Tag != "isp" {
		t.Errorf("VPN-only app to LAN with allow_lan: got %s", r)
	}
	s.apply(func(c *config.Config) { c.VPNOnly.AllowLAN = false })
	if r := l.sendFromCgroup(vpnApp, ispGw4); !r.Blocked {
		t.Errorf("VPN-only app to LAN without allow_lan: got %s", r)
	}
	l.expectResult("direct app, VPN down", l.sendFromCgroup(directApp, tUnmatched.v4), "isp")

	// Removing the app rule lifts the block.
	must(t, s.fw.DelCgroups(rules.VPN, []uint64{vpnID}))
	l.expectResult("former VPN-only app", l.sendFromCgroup(vpnApp, tUnmatched.v4), "isp")
}

func TestLifecycle(t *testing.T) {
	requireRoot(t)
	l := newLab(t)
	cfg := labConfig(t)
	l.vpnUp()

	// A first instance "crashes" without cleanup...
	s1 := newStack(t, l, cfg)
	s1.sync()
	s1.apply(nil)

	// ...and a fresh one takes over without errors or duplicates.
	s2 := newStack(t, l, cfg)
	st := s2.sync()
	s2.sync()
	s2.apply(nil)

	nft, err := nftables.New(nftables.WithNetNSFd(int(l.host)))
	must(t, err)
	countTables := func() int {
		ts, err := nft.ListTablesOfFamily(nftables.TableFamilyINet)
		must(t, err)
		n := 0
		for _, tb := range ts {
			if tb.Name == firewall.TableName {
				n++
			}
		}
		return n
	}
	countRules := func(fam int) int {
		rs, err := l.hh.RuleList(fam)
		must(t, err)
		n := 0
		for _, r := range rs {
			if r.Protocol == routing.Proto {
				n++
			}
		}
		return n
	}
	tableRoutes := func(fam int) int {
		rs, err := l.hh.RouteListFiltered(fam, &netlink.Route{Table: cfg.Routing.Table}, netlink.RT_FILTER_TABLE)
		must(t, err)
		return len(rs)
	}
	if countTables() != 1 || countRules(netlink.FAMILY_V4) != 2 || countRules(netlink.FAMILY_V6) != 2 || tableRoutes(netlink.FAMILY_V4) != 1 || tableRoutes(netlink.FAMILY_V6) != 1 {
		t.Fatalf("after restart: tables=%d rules4=%d rules6=%d routes4=%d routes6=%d",
			countTables(), countRules(netlink.FAMILY_V4), countRules(netlink.FAMILY_V6), tableRoutes(netlink.FAMILY_V4), tableRoutes(netlink.FAMILY_V6))
	}
	if v, _ := l.sys.Get("net/ipv4/conf/eth0/rp_filter"); v != "2" {
		t.Errorf("rp_filter of uplink = %s, want 2", v)
	}

	// Uplink lost: the table route goes away, rules stay.
	must(t, s2.rt.Apply(nil, nil))
	if tableRoutes(netlink.FAMILY_V4) != 0 {
		t.Error("table route not removed without uplink")
	}
	must(t, s2.rt.Apply(st.Uplink4, st.Uplink6))

	// A GeoIP-sized set (tens of thousands of ranges) must apply in one go.
	big := make([]netip.Prefix, 0, 30000)
	rnd := rand.New(rand.NewPCG(1, 2))
	for range 30000 {
		a := netip.AddrFrom4([4]byte{byte(1 + rnd.IntN(220)), byte(rnd.IntN(256)), byte(rnd.IntN(256)), 0})
		big = append(big, netip.PrefixFrom(a, 24))
	}
	spec := firewall.SpecFrom(cfg, rules.Compile(cfg))
	spec.NetDirect = append(spec.NetDirect, big...)
	start := time.Now()
	must(t, s2.fw.Apply(spec))
	t.Logf("applied ruleset with %d direct prefixes in %v", len(big), time.Since(start))

	// Clean shutdown removes everything.
	must(t, s2.fw.Close())
	must(t, s2.rt.Close())
	if countTables() != 0 || countRules(netlink.FAMILY_V4) != 0 || countRules(netlink.FAMILY_V6) != 0 || tableRoutes(netlink.FAMILY_V4) != 0 {
		t.Fatalf("after close: tables=%d rules4=%d rules6=%d routes4=%d", countTables(), countRules(netlink.FAMILY_V4), countRules(netlink.FAMILY_V6), tableRoutes(netlink.FAMILY_V4))
	}
	// rp_filter stays loose here: the crashed instance knew the original
	// value, the successor only saw 2 (restore logic: routing unit tests).
	// Traffic is back to plain routing.
	l.expectResult("after shutdown", l.send(tUnmatched.v4), "vpn")
}
