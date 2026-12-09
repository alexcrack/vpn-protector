// Package netwatch collects network snapshots (rtnetlink + NetworkManager)
// and watches for changes. Nothing here requires root.
package netwatch

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"vpn-protector/internal/vpnstate"
)

// Probe targets: well-known anycast resolvers. Only a route lookup is done;
// no packet is sent.
var (
	ProbeTarget4 = netip.MustParseAddr("1.1.1.1")
	ProbeTarget6 = netip.MustParseAddr("2606:4700:4700::1111")
)

// Collector builds snapshots. NM may be nil (NetworkManager not used).
type Collector struct {
	NM *NMClient
}

// Collect reads links, routes of all tables, egress probes and NM state.
func (c *Collector) Collect(ctx context.Context) (vpnstate.Snapshot, error) {
	s := vpnstate.Snapshot{Time: time.Now()}

	links, err := netlink.LinkList()
	if err != nil {
		return s, fmt.Errorf("list links: %w", err)
	}
	for _, l := range links {
		a := l.Attrs()
		s.Links = append(s.Links, vpnstate.Link{
			Index:     a.Index,
			Name:      a.Name,
			Kind:      l.Type(),
			AdminUp:   a.Flags&net.FlagUp != 0,
			LowerUp:   a.RawFlags&unix.IFF_LOWER_UP != 0,
			OperState: a.OperState.String(),
		})
	}

	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		routes, err := listRoutes(fam)
		if err != nil {
			return s, fmt.Errorf("list routes: %w", err)
		}
		for _, r := range routes {
			s.Routes = append(s.Routes, convertRoute(fam, r)...)
		}
	}

	s.Probes = []vpnstate.Probe{probe(4, ProbeTarget4), probe(6, ProbeTarget6)}

	if c.NM != nil {
		s.NM = c.NM.Info(ctx)
	}
	return s, nil
}

func listRoutes(fam int) ([]netlink.Route, error) {
	filter := &netlink.Route{Table: unix.RT_TABLE_UNSPEC} // all tables
	for range 3 {
		routes, err := netlink.RouteListFiltered(fam, filter, netlink.RT_FILTER_TABLE)
		if errors.Is(err, netlink.ErrDumpInterrupted) {
			continue // the table changed while dumping; retry
		}
		return routes, err
	}
	return nil, netlink.ErrDumpInterrupted
}

func familyOf(fam int) int {
	if fam == netlink.FAMILY_V6 {
		return 6
	}
	return 4
}

// convertRoute flattens a netlink route; multipath routes become one entry
// per nexthop.
func convertRoute(fam int, r netlink.Route) []vpnstate.Route {
	base := vpnstate.Route{
		Family: familyOf(fam),
		Table:  r.Table,
		Type:   r.Type,
		Metric: r.Priority,
	}
	if r.Dst != nil {
		if p, ok := prefixOf(r.Dst); ok {
			base.Dst = p
		}
	} else if fam == netlink.FAMILY_V6 {
		base.Dst = netip.MustParsePrefix("::/0")
	} else {
		base.Dst = netip.MustParsePrefix("0.0.0.0/0")
	}
	if len(r.MultiPath) == 0 {
		base.LinkIndex = r.LinkIndex
		base.Gateway = addrOf(r.Gw)
		return []vpnstate.Route{base}
	}
	out := make([]vpnstate.Route, 0, len(r.MultiPath))
	for _, nh := range r.MultiPath {
		x := base
		x.LinkIndex = nh.LinkIndex
		x.Gateway = addrOf(nh.Gw)
		out = append(out, x)
	}
	return out
}

func prefixOf(n *net.IPNet) (netip.Prefix, bool) {
	a, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	bits, _ := n.Mask.Size()
	a = a.Unmap()
	return netip.PrefixFrom(a, bits).Masked(), true
}

func addrOf(ip net.IP) netip.Addr {
	if ip == nil {
		return netip.Addr{}
	}
	a, _ := netip.AddrFromSlice(ip)
	return a.Unmap()
}

func probe(family int, target netip.Addr) vpnstate.Probe {
	p := vpnstate.Probe{Family: family, Target: target}
	routes, err := netlink.RouteGet(net.IP(target.AsSlice()))
	if err != nil {
		p.Err = err.Error()
		return p
	}
	if len(routes) == 0 {
		p.Err = "no route"
		return p
	}
	r := routes[0]
	p.LinkIndex = r.LinkIndex
	p.Gateway = addrOf(r.Gw)
	p.Src = addrOf(r.Src)
	return p
}
