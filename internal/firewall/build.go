package firewall

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"vpn-protector/internal/config"
)

// NFLogGroup receives the headers of packets the kill switch drops;
// NFLogSnapLen bytes of each are copied (IPv6 with extension headers plus
// the ports).
const (
	NFLogGroup   = 7801
	NFLogSnapLen = 128
)

// Set names.
const (
	SetLAN4       = "lan4"
	SetLAN6       = "lan6"
	SetNetDirect4 = "net_direct4"
	SetNetDirect6 = "net_direct6"
	SetNetVPN4    = "net_vpn4"
	SetNetVPN6    = "net_vpn6"
	SetDstDirect4 = "dst_direct4" // DNS-learned
	SetDstDirect6 = "dst_direct6"
	SetDstVPN4    = "dst_vpn4"
	SetDstVPN6    = "dst_vpn6"
	SetCgDirect   = "cg_direct" // cgroup v2 ids of direct apps
	SetCgVPN      = "cg_vpn"    // cgroup v2 ids of VPN-only apps
)

// Chain names.
const (
	ChainRouteOut  = "route_out"  // type route, hook output: classification
	ChainVPNApp    = "vpn_app"    // VPN-only app packets
	ChainDirect    = "direct"     // set direct mark (+ ct mark)
	ChainGuard     = "guard"      // set guard mark
	ChainGuardPost = "guard_post" // filter, hook postrouting: enforce guard
	ChainNATPost   = "nat_post"   // nat, hook postrouting: masquerade direct
)

type setDef struct {
	Set   *nftables.Set
	Elems []nftables.SetElement // static content
}

type ruleDef struct {
	Text  string // nft-like description; also stored as rule comment
	Exprs []expr.Any
}

type chainDef struct {
	Chain *nftables.Chain
	Rules []ruleDef
}

type ruleset struct {
	Table  *nftables.Table
	Sets   []setDef
	Chains []*chainDef
}

func (rs *ruleset) set(name string) *nftables.Set {
	for _, s := range rs.Sets {
		if s.Set.Name == name {
			return s.Set
		}
	}
	panic("unknown set " + name)
}

// build generates the complete ruleset for a spec. It is pure: no kernel
// access, so it can be rendered (--dry-run) and interpreted in tests.
func build(spec Spec) *ruleset {
	t := &nftables.Table{Family: nftables.TableFamilyINet, Name: TableName}
	rs := &ruleset{Table: t}

	var id uint32
	addSet := func(name string, typ nftables.SetDatatype, interval bool, prefixes []netip.Prefix, family int) {
		id++
		s := &nftables.Set{Table: t, Name: name, ID: id, KeyType: typ, Interval: interval}
		var elems []nftables.SetElement
		if interval {
			elems = intervalElems(intervals(prefixes, family))
		}
		rs.Sets = append(rs.Sets, setDef{Set: s, Elems: elems})
	}
	addSet(SetLAN4, nftables.TypeIPAddr, true, spec.LAN, 4)
	addSet(SetLAN6, nftables.TypeIP6Addr, true, spec.LAN, 6)
	addSet(SetNetDirect4, nftables.TypeIPAddr, true, spec.NetDirect, 4)
	addSet(SetNetDirect6, nftables.TypeIP6Addr, true, spec.NetDirect, 6)
	addSet(SetNetVPN4, nftables.TypeIPAddr, true, spec.NetVPN, 4)
	addSet(SetNetVPN6, nftables.TypeIP6Addr, true, spec.NetVPN, 6)
	addSet(SetDstDirect4, nftables.TypeIPAddr, false, nil, 4)
	addSet(SetDstDirect6, nftables.TypeIP6Addr, false, nil, 6)
	addSet(SetDstVPN4, nftables.TypeIPAddr, false, nil, 4)
	addSet(SetDstVPN6, nftables.TypeIP6Addr, false, nil, 6)
	addSet(SetCgDirect, nftables.TypeCGroupV2, false, nil, 0)
	addSet(SetCgVPN, nftables.TypeCGroupV2, false, nil, 0)

	chain := func(name string, typ nftables.ChainType, hook *nftables.ChainHook, prio *nftables.ChainPriority) *chainDef {
		c := &nftables.Chain{Table: t, Name: name}
		if hook != nil {
			c.Type, c.Hooknum, c.Priority = typ, hook, prio
			accept := nftables.ChainPolicyAccept
			c.Policy = &accept
		}
		cd := &chainDef{Chain: c}
		rs.Chains = append(rs.Chains, cd)
		return cd
	}
	// Regular chains must exist before base chains reference them, so they
	// are created first (Apply keeps this order).
	vpnApp := chain(ChainVPNApp, "", nil, nil)
	direct := chain(ChainDirect, "", nil, nil)
	guard := chain(ChainGuard, "", nil, nil)

	mark, gmark := spec.Mark, spec.GuardMark

	// vpn_app: VPN-only app packets. LAN allowed if configured; otherwise
	// tag with the guard mark.
	if spec.AllowLAN {
		vpnApp.add("ip daddr @lan4 return", daddrIn(4, rs.set(SetLAN4)), ret())
		vpnApp.add("ip6 daddr @lan6 return", daddrIn(6, rs.set(SetLAN6)), ret())
	}
	vpnApp.add(fmt.Sprintf("meta mark set %#x", gmark), setMark(gmark))

	direct.add(fmt.Sprintf("meta mark set %#x ct mark set meta mark", mark), setMark(mark), ctMarkFromMeta())
	guard.add(fmt.Sprintf("meta mark set %#x", gmark), setMark(gmark))

	// route_out: classification in precedence order (docs/PLAN.md §4,
	// reference implementation rules.Decide).
	ro := chain(ChainRouteOut, nftables.ChainTypeRoute, nftables.ChainHookOutput, nftables.ChainPriorityMangle)
	ro.add("meta mark != 0x0 return  # marked by another program (WireGuard, Tailscale, SO_MARK)",
		[]expr.Any{loadMark(), cmp(expr.CmpOpNeq, u32(0))}, ret())
	ro.add(fmt.Sprintf("ct mark %#x meta mark set %#x return  # keep established direct connections direct", mark, mark),
		[]expr.Any{&expr.Ct{Key: expr.CtKeyMARK, Register: 1}, cmp(expr.CmpOpEq, u32(mark))}, setMark(mark), ret())
	for l := uint32(1); l <= MaxCgroupLevel; l++ {
		ro.add(fmt.Sprintf("socket cgroupv2 level %d @%s goto %s", l, SetCgVPN, ChainVPNApp),
			cgroupIn(l, rs.set(SetCgVPN)), gotoChain(ChainVPNApp))
	}
	ro.add("ip daddr @lan4 return", daddrIn(4, rs.set(SetLAN4)), ret())
	ro.add("ip6 daddr @lan6 return", daddrIn(6, rs.set(SetLAN6)), ret())
	if spec.Enabled {
		for l := uint32(1); l <= MaxCgroupLevel; l++ {
			ro.add(fmt.Sprintf("socket cgroupv2 level %d @%s goto %s", l, SetCgDirect, ChainDirect),
				cgroupIn(l, rs.set(SetCgDirect)), gotoChain(ChainDirect))
		}
	}
	for _, s := range []struct {
		fam  int
		name string
	}{{4, SetDstVPN4}, {4, SetNetVPN4}, {6, SetDstVPN6}, {6, SetNetVPN6}} {
		ro.add(fmt.Sprintf("%s daddr @%s goto %s", ipKw(s.fam), s.name, ChainGuard), daddrIn(s.fam, rs.set(s.name)), gotoChain(ChainGuard))
	}
	if spec.Enabled {
		for _, s := range []struct {
			fam  int
			name string
		}{{4, SetDstDirect4}, {4, SetNetDirect4}, {6, SetDstDirect6}, {6, SetNetDirect6}} {
			ro.add(fmt.Sprintf("%s daddr @%s goto %s", ipKw(s.fam), s.name, ChainDirect), daddrIn(s.fam, rs.set(s.name)), gotoChain(ChainDirect))
		}
		if spec.Mode == config.ModeDirectDefault {
			ro.add("goto direct  # mode direct-default", gotoChain(ChainDirect))
		}
	}

	// guard_post: VPN-only packets may leave only via lo or a VPN interface.
	gp := chain(ChainGuardPost, nftables.ChainTypeFilter, nftables.ChainHookPostrouting, nftables.ChainPriorityFilter)
	gp.add(fmt.Sprintf("meta mark != %#x return", gmark), []expr.Any{loadMark(), cmp(expr.CmpOpNeq, u32(gmark))}, ret())
	gp.add(`oifname "lo" return`, oifname("lo"), ret())
	for _, p := range spec.VPNIfaces {
		gp.add(fmt.Sprintf("oifname %q return", p), oifname(p), ret())
	}
	// Copy the headers of dropped packets to the daemon (internal/blocked),
	// rate-limited; packets over the limit are dropped without a copy.
	gp.add(fmt.Sprintf("limit rate 10/second burst 20 packets log group %d snaplen %d", NFLogGroup, NFLogSnapLen),
		&expr.Limit{Type: expr.LimitTypePkts, Rate: 10, Unit: expr.LimitTimeSecond, Burst: 20},
		&expr.Log{Key: 1<<unix.NFTA_LOG_GROUP | 1<<unix.NFTA_LOG_SNAPLEN, Group: NFLogGroup, Snaplen: NFLogSnapLen})
	gp.add("counter drop  # VPN-only traffic without VPN", &expr.Counter{}, &expr.Verdict{Kind: expr.VerdictDrop})

	// nat_post: direct packets got their source address from the VPN route
	// at connect() time; rewrite it to the uplink address.
	np := chain(ChainNATPost, nftables.ChainTypeNAT, nftables.ChainHookPostrouting, nftables.ChainPriorityNATSource)
	np.add(fmt.Sprintf("meta mark %#x masquerade", mark), []expr.Any{loadMark(), cmp(expr.CmpOpEq, u32(mark))}, &expr.Masq{})

	return rs
}

func (c *chainDef) add(text string, parts ...any) {
	var ex []expr.Any
	for _, p := range parts {
		switch v := p.(type) {
		case expr.Any:
			ex = append(ex, v)
		case []expr.Any:
			ex = append(ex, v...)
		default:
			panic(fmt.Sprintf("unexpected rule part %T", p))
		}
	}
	c.Rules = append(c.Rules, ruleDef{Text: text, Exprs: ex})
}

func u32(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }

func loadMark() expr.Any { return &expr.Meta{Key: expr.MetaKeyMARK, Register: 1} }

func cmp(op expr.CmpOp, data []byte) expr.Any { return &expr.Cmp{Op: op, Register: 1, Data: data} }

func ret() expr.Any { return &expr.Verdict{Kind: expr.VerdictReturn} }

func gotoChain(name string) expr.Any { return &expr.Verdict{Kind: expr.VerdictGoto, Chain: name} }

func setMark(m uint32) []expr.Any {
	return []expr.Any{
		&expr.Immediate{Register: 1, Data: u32(m)},
		&expr.Meta{Key: expr.MetaKeyMARK, SourceRegister: true, Register: 1},
	}
}

func ctMarkFromMeta() []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
		&expr.Ct{Key: expr.CtKeyMARK, Register: 1, SourceRegister: true},
	}
}

// daddrIn matches packets of the given family whose destination is in set.
func daddrIn(family int, s *nftables.Set) []expr.Any {
	proto, off, ln := byte(unix.NFPROTO_IPV4), uint32(16), uint32(4)
	if family == 6 {
		proto, off, ln = unix.NFPROTO_IPV6, 24, 16
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		cmp(expr.CmpOpEq, []byte{proto}),
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: off, Len: ln},
		&expr.Lookup{SourceRegister: 1, SetName: s.Name, SetID: s.ID},
	}
}

// cgroupIn matches sockets whose cgroup ancestor at level is in set.
func cgroupIn(level uint32, s *nftables.Set) []expr.Any {
	return []expr.Any{
		&expr.Socket{Key: expr.SocketKeyCgroupv2, Level: level, Register: 1},
		&expr.Lookup{SourceRegister: 1, SetName: s.Name, SetID: s.ID},
	}
}

// oifname matches an interface name; "prefix*" compares only the prefix
// (like nft wildcards), exact names compare all IFNAMSIZ bytes.
func oifname(pattern string) []expr.Any {
	var data []byte
	if p, ok := strings.CutSuffix(pattern, "*"); ok {
		data = []byte(p)
	} else {
		data = make([]byte, unix.IFNAMSIZ)
		copy(data, pattern)
	}
	return []expr.Any{&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1}, cmp(expr.CmpOpEq, data)}
}

func ipKw(family int) string {
	if family == 6 {
		return "ip6"
	}
	return "ip"
}

// intervalElems encodes ranges as nftables interval elements: a start key
// and an end key (first address after the range) flagged IntervalEnd.
func intervalElems(ivs []interval) []nftables.SetElement {
	var out []nftables.SetElement
	for _, iv := range ivs {
		out = append(out, nftables.SetElement{Key: iv.Start.AsSlice()})
		if !iv.Open {
			out = append(out, nftables.SetElement{Key: iv.End.AsSlice(), IntervalEnd: true})
		}
	}
	return out
}
