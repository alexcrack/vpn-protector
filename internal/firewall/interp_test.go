package firewall

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"

	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"vpn-protector/internal/config"
	"vpn-protector/internal/rules"
)

// A tiny interpreter for the subset of nftables expressions build() emits.
// It lets the generated ruleset be checked against rules.Decide without root.

type pkt struct {
	family  int
	dst     netip.Addr
	mark    uint32
	ctmark  uint32
	cgroups []uint64 // cgroup ancestry: cgroups[i] is the id at level i+1
	oif     string
}

type interp struct {
	t     *testing.T
	rs    *ruleset
	dyn   map[string]map[string]bool // dynamic set contents
	masq  bool
	steps int
}

func (in *interp) member(set string, key []byte) bool {
	for _, sd := range in.rs.Sets {
		if sd.Set.Name != set {
			continue
		}
		if !sd.Set.Interval {
			return in.dyn[set][string(key)]
		}
		a, _ := netip.AddrFromSlice(key)
		for i := 0; i < len(sd.Elems); i++ {
			start, _ := netip.AddrFromSlice(sd.Elems[i].Key)
			if i+1 < len(sd.Elems) && sd.Elems[i+1].IntervalEnd {
				end, _ := netip.AddrFromSlice(sd.Elems[i+1].Key)
				if a.Compare(start) >= 0 && a.Compare(end) < 0 {
					return true
				}
				i++
			} else if a.Compare(start) >= 0 {
				return true
			}
		}
		return false
	}
	in.t.Fatalf("lookup in unknown set %s", set)
	return false
}

// runBase runs a base chain and returns "accept" or "drop".
func (in *interp) runBase(chain string, p *pkt) string {
	if r := in.run(chain, p); r == "drop" {
		return "drop"
	}
	return "accept" // policy accept
}

// run returns "continue" (fell off / returned), "accept" or "drop".
func (in *interp) run(chain string, p *pkt) string {
	var cd *chainDef
	for _, c := range in.rs.Chains {
		if c.Chain.Name == chain {
			cd = c
		}
	}
	if cd == nil {
		in.t.Fatalf("unknown chain %s", chain)
	}
	for _, r := range cd.Rules {
		if in.steps++; in.steps > 10000 {
			in.t.Fatal("loop in ruleset")
		}
		matched, v := in.eval(r, p)
		if !matched || v == nil {
			continue
		}
		switch v.Kind {
		case expr.VerdictReturn:
			return "continue"
		case expr.VerdictGoto:
			return in.run(v.Chain, p)
		case expr.VerdictJump:
			if res := in.run(v.Chain, p); res != "continue" {
				return res
			}
		case expr.VerdictAccept:
			return "accept"
		case expr.VerdictDrop:
			return "drop"
		default:
			in.t.Fatalf("unsupported verdict %v", v.Kind)
		}
	}
	return "continue"
}

func (in *interp) eval(r ruleDef, p *pkt) (bool, *expr.Verdict) {
	var reg []byte
	var verdict *expr.Verdict
	for _, e := range r.Exprs {
		switch x := e.(type) {
		case *expr.Meta:
			if x.SourceRegister {
				if x.Key != expr.MetaKeyMARK {
					in.t.Fatalf("meta set %v unsupported", x.Key)
				}
				p.mark = binary.NativeEndian.Uint32(reg)
				continue
			}
			switch x.Key {
			case expr.MetaKeyMARK:
				reg = binary.NativeEndian.AppendUint32(nil, p.mark)
			case expr.MetaKeyNFPROTO:
				reg = []byte{unix.NFPROTO_IPV4}
				if p.family == 6 {
					reg = []byte{unix.NFPROTO_IPV6}
				}
			case expr.MetaKeyOIFNAME:
				reg = make([]byte, unix.IFNAMSIZ)
				copy(reg, p.oif)
			default:
				in.t.Fatalf("meta key %v unsupported", x.Key)
			}
		case *expr.Cmp:
			eq := bytes.Equal(reg[:len(x.Data)], x.Data)
			if (x.Op == expr.CmpOpEq) != eq {
				return false, nil
			}
		case *expr.Payload:
			want := 4
			if x.Offset == 24 && x.Len == 16 {
				want = 6
			} else if x.Offset != 16 || x.Len != 4 {
				in.t.Fatalf("payload %+v unsupported", x)
			}
			if p.family != want {
				in.t.Fatalf("rule %q reads the %d-byte daddr of an IPv%d packet: missing nfproto check", r.Text, x.Len, p.family)
			}
			reg = p.dst.AsSlice()
		case *expr.Lookup:
			if in.member(x.SetName, reg) == x.Invert {
				return false, nil
			}
		case *expr.Socket:
			if x.Key != expr.SocketKeyCgroupv2 {
				in.t.Fatalf("socket key %v unsupported", x.Key)
			}
			if int(x.Level) > len(p.cgroups) || x.Level == 0 {
				return false, nil // NFT_BREAK
			}
			reg = cgroupKey(p.cgroups[x.Level-1])
		case *expr.Ct:
			if x.Key != expr.CtKeyMARK {
				in.t.Fatalf("ct key %v unsupported", x.Key)
			}
			if x.SourceRegister {
				p.ctmark = binary.NativeEndian.Uint32(reg)
			} else {
				reg = binary.NativeEndian.AppendUint32(nil, p.ctmark)
			}
		case *expr.Immediate:
			reg = x.Data
		case *expr.Counter, *expr.Limit, *expr.Log:
			// no effect on the verdict (the interpreter never hits the limit)
		case *expr.Masq:
			in.masq = true
		case *expr.Verdict:
			verdict = x
		default:
			in.t.Fatalf("expression %T unsupported", e)
		}
	}
	return true, verdict
}

const (
	testMark  = 0x1
	testGuard = 0x2
	premark   = 0xca6c // WireGuard's fwmark
)

var (
	appCgroups = []uint64{1001, 1002, 1003, 1004, 1005, 1006} // app cgroup at level 5, socket in a child
	otherCg    = []uint64{1001, 1002, 1003, 2004, 2005}
)

func TestRulesetMatchesDecide(t *testing.T) {
	type dstKind struct {
		name    string
		v4, v6  string
		verdict rules.Verdict
		lan     bool
	}
	dsts := []dstKind{
		{"unmatched", "198.51.100.10", "2001:db8:100::10", rules.None, false},
		{"dns-direct", "198.51.100.11", "2001:db8:100::11", rules.Direct, false},
		{"net-direct", "203.0.113.5", "2001:db8:200::5", rules.Direct, false},
		{"dns-vpn", "198.51.100.13", "2001:db8:100::13", rules.VPN, false},
		{"net-vpn", "192.0.2.7", "2001:db8:300::7", rules.VPN, false},
		{"lan", "192.168.1.10", "fe80::1", rules.None, true},
		{"never-touch", "100.101.102.103", "fd00::5", rules.None, true},
	}
	n := 0
	for _, mode := range []config.Mode{config.ModeVPNDefault, config.ModeDirectDefault} {
		for _, enabled := range []bool{true, false} {
			for _, allowLAN := range []bool{true, false} {
				spec := Spec{
					Mode: mode, Enabled: enabled, AllowLAN: allowLAN, Mark: testMark, GuardMark: testGuard,
					VPNIfaces: []string{"wg*", "outline*", "tun0"},
					LAN:       BuiltinLAN,
					NetDirect: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8:200::/48")},
					NetVPN:    []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:300::/48")},
				}
				rs := build(spec)
				for _, app := range []rules.Verdict{rules.None, rules.Direct, rules.VPN} {
					dyn := map[string]map[string]bool{
						SetDstDirect4: {string(netip.MustParseAddr("198.51.100.11").AsSlice()): true},
						SetDstDirect6: {string(netip.MustParseAddr("2001:db8:100::11").AsSlice()): true},
						SetDstVPN4:    {string(netip.MustParseAddr("198.51.100.13").AsSlice()): true},
						SetDstVPN6:    {string(netip.MustParseAddr("2001:db8:100::13").AsSlice()): true},
						SetCgDirect:   {},
						SetCgVPN:      {},
					}
					cgs := otherCg
					switch app {
					case rules.Direct:
						dyn[SetCgDirect][string(cgroupKey(1005))] = true
						cgs = appCgroups
					case rules.VPN:
						dyn[SetCgVPN][string(cgroupKey(1005))] = true
						cgs = appCgroups
					}
					for _, d := range dsts {
						for _, fam := range []int{4, 6} {
							for _, pre := range []bool{false, true} {
								n++
								name := fmt.Sprintf("%s/enabled=%v/lan=%v/app=%v/dst=%s/v%d/premarked=%v", mode, enabled, allowLAN, app, d.name, fam, pre)
								dst := d.v4
								if fam == 6 {
									dst = d.v6
								}
								p := &pkt{family: fam, dst: netip.MustParseAddr(dst), cgroups: cgs}
								if pre {
									p.mark = premark
								}
								want := rules.Decide(mode, enabled, allowLAN, rules.Packet{PreMarked: pre, LAN: d.lan, App: app, Dst: d.verdict})
								checkPacket(t, name, rs, dyn, p, want)
							}
						}
					}
				}
			}
		}
	}
	t.Logf("checked %d combinations", n)
}

func checkPacket(t *testing.T, name string, rs *ruleset, dyn map[string]map[string]bool, p *pkt, want rules.Decision) {
	t.Helper()
	initial := p.mark
	in := &interp{t: t, rs: rs, dyn: dyn}
	in.runBase(ChainRouteOut, p)
	switch {
	case want.Direct && (p.mark != testMark || p.ctmark != testMark):
		t.Errorf("%s: want direct (%s), got mark=%#x ctmark=%#x", name, want.Reason, p.mark, p.ctmark)
	case want.RequireVPN && p.mark != testGuard:
		t.Errorf("%s: want guard (%s), got mark=%#x", name, want.Reason, p.mark)
	case !want.Direct && !want.RequireVPN && p.mark != initial:
		t.Errorf("%s: want untouched (%s), got mark=%#x", name, want.Reason, p.mark)
	}

	// Enforcement in postrouting for each possible egress interface.
	for _, oif := range []string{"wlp0s20f3", "wg0", "outline0", "lo", "tun0", "tun1"} {
		q := *p
		q.oif = oif
		got := (&interp{t: t, rs: rs, dyn: dyn}).runBase(ChainGuardPost, &q)
		viaVPN := oif == "wg0" || oif == "outline0" || oif == "lo" || oif == "tun0"
		wantDrop := want.RequireVPN && !viaVPN
		if (got == "drop") != wantDrop {
			t.Errorf("%s: oif %s: guard verdict %s, want drop=%v", name, oif, got, wantDrop)
		}
	}

	nat := &interp{t: t, rs: rs, dyn: dyn}
	q := *p
	nat.runBase(ChainNATPost, &q)
	if nat.masq != want.Direct {
		t.Errorf("%s: masquerade=%v want %v", name, nat.masq, want.Direct)
	}
}

func TestEstablishedDirectConnectionStaysDirect(t *testing.T) {
	rs := build(Spec{Mode: config.ModeVPNDefault, Enabled: true, Mark: testMark, GuardMark: testGuard, LAN: BuiltinLAN})
	// The address expired from the DNS set, but conntrack remembers the mark.
	p := &pkt{family: 4, dst: netip.MustParseAddr("198.51.100.11"), ctmark: testMark}
	(&interp{t: t, rs: rs, dyn: map[string]map[string]bool{}}).runBase(ChainRouteOut, p)
	if p.mark != testMark {
		t.Fatalf("mark=%#x, want direct via ct mark", p.mark)
	}
}

func TestIntervals(t *testing.T) {
	P := netip.MustParsePrefix
	got := intervals([]netip.Prefix{
		P("10.0.0.0/8"), P("10.1.0.0/16"), // contained
		P("192.168.0.0/24"), P("192.168.1.0/24"), // adjacent: merged
		P("1.2.3.4/32"),
		P("255.255.255.0/24"), // up to the last address: open
		P("2001:db8::/32"),    // other family: ignored
	}, 4)
	want := []string{"1.2.3.4-1.2.3.5", "10.0.0.0-11.0.0.0", "192.168.0.0-192.168.2.0", "255.255.255.0-open"}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i, iv := range got {
		s := iv.Start.String() + "-" + iv.End.String()
		if iv.Open {
			s = iv.Start.String() + "-open"
		}
		if s != want[i] {
			t.Errorf("interval %d = %s want %s", i, s, want[i])
		}
	}
	v6 := intervals([]netip.Prefix{P("fc00::/7"), P("fd00::/8"), P("1.0.0.0/8")}, 6)
	if len(v6) != 1 || v6[0].Start.String() != "fc00::" || v6[0].End.String() != "fe00::" {
		t.Fatalf("v6 = %+v", v6)
	}
	elems := intervalElems(got)
	if len(elems) != 7 || !elems[1].IntervalEnd || elems[6].IntervalEnd {
		t.Fatalf("elements = %+v", elems)
	}
}

func TestRender(t *testing.T) {
	var b bytes.Buffer
	Render(&b, Spec{Mode: config.ModeDirectDefault, Enabled: true, Mark: 1, GuardMark: 2, VPNIfaces: []string{"wg*"}, LAN: BuiltinLAN})
	out := b.String()
	for _, want := range []string{"table inet vpn_protector", "chain route_out", "type route hook output priority -150", "goto direct  # mode direct-default", `oifname "wg*" return`, "masquerade", "10.0.0.0-10.255.255.255"} {
		if !bytes.Contains(b.Bytes(), []byte(want)) {
			t.Errorf("render output lacks %q:\n%s", want, out)
		}
	}
}

func TestSpecFrom(t *testing.T) {
	c := config.Default()
	c.NeverTouch = []string{"198.18.0.0/15"}
	c.Rules = append(c.Rules, config.Rule{Type: config.RuleCIDR, Value: "203.0.113.0/24", Action: config.ActionVPN, Enabled: true})
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
	s := SpecFrom(c, rules.Compile(c))
	if len(s.NetVPN) != 1 || len(s.NetDirect) != 0 || s.LAN[len(s.LAN)-1] != netip.MustParsePrefix("198.18.0.0/15") || s.Mark != 1 || s.GuardMark != 2 {
		t.Fatalf("spec = %+v", s)
	}
}

func TestAddCountries(t *testing.T) {
	c := config.Default()
	c.Rules = []config.Rule{
		{Type: config.RuleCountry, Value: "BY", Action: config.ActionDirect, Enabled: true},
		{Type: config.RuleCountry, Value: "XX", Action: config.ActionVPN, Enabled: true},
		{Type: config.RuleCountry, Value: "DE", Action: config.ActionVPN, Enabled: true},
		{Type: config.RuleCIDR, Value: "198.18.0.0/15", Action: config.ActionVPN, Enabled: true},
	}
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
	rs := rules.Compile(c)
	s := SpecFrom(c, rs)
	data := map[string][2][]netip.Prefix{
		"BY": {{netip.MustParsePrefix("178.120.0.0/15")}, {netip.MustParsePrefix("2a00:1760::/29")}},
		"DE": {{netip.MustParsePrefix("5.1.0.0/16")}, nil},
	}
	missing := s.AddCountries(rs, func(cc string) ([]netip.Prefix, []netip.Prefix, bool) {
		d, ok := data[cc]
		return d[0], d[1], ok
	})
	if fmt.Sprint(missing) != "[XX]" {
		t.Errorf("missing %v", missing)
	}
	if fmt.Sprint(s.NetDirect) != "[178.120.0.0/15 2a00:1760::/29]" || fmt.Sprint(s.NetVPN) != "[198.18.0.0/15 5.1.0.0/16]" {
		t.Errorf("direct %v vpn %v", s.NetDirect, s.NetVPN)
	}
}
