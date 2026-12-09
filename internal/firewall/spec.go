// Package firewall owns the nftables table `inet vpn_protector`: it marks
// packets for direct routing, tags VPN-only packets with a guard mark and
// drops them unless they leave via a VPN, and masquerades direct traffic.
// See docs/PLAN.md §5.1.
package firewall

import (
	"net/netip"
	"slices"

	"vpn-protector/internal/config"
	"vpn-protector/internal/rules"
)

const TableName = "vpn_protector"

// MaxCgroupLevel: `socket cgroupv2 level N` lookups are generated for
// N = 1..MaxCgroupLevel. App cgroups (…/app.slice/app-x.scope/vpn-protector-…)
// sit at level 5–7.
const MaxCgroupLevel = 10

// Spec is everything the generated ruleset depends on. Dynamic set contents
// (DNS-learned IPs, cgroup ids) are not part of it.
type Spec struct {
	Mode      config.Mode
	Enabled   bool
	AllowLAN  bool
	Mark      uint32 // direct
	GuardMark uint32 // VPN-only
	// VPNIfaces: interface patterns VPN-only packets may leave through.
	VPNIfaces []string
	// LAN: destinations never rerouted (builtin ranges + never_touch).
	LAN []netip.Prefix
	// Static networks from CIDR rules and GeoIP countries.
	NetDirect, NetVPN []netip.Prefix
}

// BuiltinLAN are destinations that are never rerouted: loopback, private,
// CGNAT (Tailscale), link-local, multicast, broadcast, ULA, and the DNS
// proxy's dummy address (192.0.0.8, internal/resolved).
var BuiltinLAN = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.8/32", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
		"::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// SpecFrom builds the spec from config and compiled rules.
func SpecFrom(c *config.Config, rs *rules.Set) Spec {
	s := Spec{
		Mode:      c.Mode,
		Enabled:   c.Enabled,
		AllowLAN:  c.VPNOnly.AllowLAN,
		Mark:      c.Routing.FwMark,
		GuardMark: c.Routing.GuardMark,
		VPNIfaces: slices.Clone(c.VPNInterfaces),
		LAN:       slices.Clone(BuiltinLAN),
		NetDirect: slices.Clone(rs.CIDRs[rules.Direct]),
		NetVPN:    slices.Clone(rs.CIDRs[rules.VPN]),
	}
	for _, p := range c.NeverTouch {
		if pp, err := netip.ParsePrefix(p); err == nil {
			s.LAN = append(s.LAN, pp)
		}
	}
	return s
}

// CountryLookup returns a country's prefixes; ok is false without data.
type CountryLookup func(cc string) (v4, v6 []netip.Prefix, ok bool)

// AddCountries adds the prefixes of the countries in country rules to the
// static networks and returns the countries without data (their rules
// match nothing until the data arrives).
func (s *Spec) AddCountries(rs *rules.Set, lookup CountryLookup) (missing []string) {
	for _, v := range []rules.Verdict{rules.Direct, rules.VPN} {
		for _, cc := range rs.Countries[v] {
			v4, v6, ok := lookup(cc)
			if !ok {
				missing = append(missing, cc)
				continue
			}
			dst := &s.NetDirect
			if v == rules.VPN {
				dst = &s.NetVPN
			}
			*dst = append(append(*dst, v4...), v6...)
		}
	}
	slices.Sort(missing)
	return slices.Compact(missing)
}

// interval is a half-open address range [Start, End). Open means the range
// extends to the end of the address space (End is invalid then).
type interval struct {
	Start, End netip.Addr
	Open       bool
}

// intervals merges overlapping and adjacent prefixes of one family (4 or 6)
// into sorted, disjoint half-open ranges, as nftables interval sets require
// (the kernel rejects overlapping elements).
func intervals(prefixes []netip.Prefix, family int) []interval {
	var ps []netip.Prefix
	for _, p := range prefixes {
		p = p.Masked()
		if (family == 4) == p.Addr().Is4() {
			ps = append(ps, p)
		}
	}
	slices.SortFunc(ps, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })

	var out []interval
	for _, p := range ps {
		last := lastAddr(p)
		end := last.Next() // invalid when last is the final address
		if n := len(out); n > 0 {
			cur := &out[n-1]
			if cur.Open || p.Addr().Compare(cur.End) <= 0 { // overlaps or touches
				if cur.Open {
					continue
				}
				if !end.IsValid() {
					cur.Open, cur.End = true, netip.Addr{}
				} else if end.Compare(cur.End) > 0 {
					cur.End = end
				}
				continue
			}
		}
		out = append(out, interval{Start: p.Addr(), End: end, Open: !end.IsValid()})
	}
	return out
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	bits := p.Bits()
	for i := range b {
		for j := 0; j < 8; j++ {
			if i*8+j >= bits {
				b[i] |= 0x80 >> j
			}
		}
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}
