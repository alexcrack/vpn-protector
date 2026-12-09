package rules

import (
	"net/netip"
	"testing"

	"vpn-protector/internal/config"
)

func TestMatch(t *testing.T) {
	m := NewMatcher([]string{"ru", "youtube.com", "googlevideo.com"}, []string{"vk.ru", "youtube.com"})
	cases := []struct {
		name  string
		want  Verdict
		entry string
	}{
		{"ya.ru", Direct, "ru"},
		{"YA.RU.", Direct, "ru"},
		{"ru", Direct, "ru"},
		{"vk.ru", VPN, "vk.ru"},
		{"api.vk.ru", VPN, "vk.ru"},
		{"notvk.ru", Direct, "ru"},
		{"youtube.com", VPN, "youtube.com"}, // listed in both: VPN wins
		{"rr1---sn-abc.googlevideo.com", Direct, "googlevideo.com"},
		{"fakegooglevideo.com", None, ""},
		{"example.com", None, ""},
		{"", None, ""},
	}
	for _, c := range cases {
		v, e := m.Match(c.name)
		if v != c.want || e != c.entry {
			t.Errorf("Match(%q) = %v,%q want %v,%q", c.name, v, e, c.want, c.entry)
		}
	}
	var nilM *Matcher
	if v, _ := nilM.Match("x.ru"); v != None {
		t.Fatal("nil matcher must not match")
	}
}

func TestCompile(t *testing.T) {
	c := config.Default()
	c.Rules = []config.Rule{
		{Type: config.RuleDomain, Value: "ru", Action: config.ActionDirect, Enabled: true},
		{Type: config.RuleDomain, Value: "vk.ru", Action: config.ActionVPN, Enabled: true},
		{Type: config.RuleDomain, Value: "off.example", Action: config.ActionDirect, Enabled: false},
		{Type: config.RuleCIDR, Value: "203.0.113.0/24", Action: config.ActionDirect, Enabled: true},
		{Type: config.RuleCountry, Value: "BY", Action: config.ActionDirect, Enabled: true},
		{Type: config.RuleApp, Value: "telegram-desktop", Action: config.ActionVPN, Enabled: true},
	}
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
	s := Compile(c)
	if v, _ := s.Domains.Match("m.vk.ru"); v != VPN {
		t.Errorf("m.vk.ru = %v", v)
	}
	if v, _ := s.Domains.Match("x.off.example"); v != None {
		t.Errorf("disabled rule matched: %v", v)
	}
	if got := s.CIDRs[Direct]; len(got) != 1 || got[0] != netip.MustParsePrefix("203.0.113.0/24") {
		t.Errorf("CIDRs = %v", got)
	}
	if got := s.Countries[Direct]; len(got) != 1 || got[0] != "BY" {
		t.Errorf("Countries = %v", got)
	}
	if got := s.Apps[VPN]; len(got) != 1 || got[0] != "telegram-desktop" {
		t.Errorf("Apps = %v", got)
	}
}

func TestDecide(t *testing.T) {
	vd, dd := config.ModeVPNDefault, config.ModeDirectDefault
	cases := []struct {
		name              string
		mode              config.Mode
		enabled, allowLAN bool
		p                 Packet
		direct, reqVPN    bool
	}{
		{"unmatched vpn-default", vd, true, true, Packet{}, false, false},
		{"unmatched direct-default", dd, true, true, Packet{}, true, false},
		{"direct dst", vd, true, true, Packet{Dst: Direct}, true, false},
		{"vpn dst in direct-default", dd, true, true, Packet{Dst: VPN}, false, true},
		{"vpn dst in vpn-default is still enforced", vd, true, true, Packet{Dst: VPN}, false, true},
		{"pre-marked is never touched", dd, true, false, Packet{PreMarked: true, App: VPN, Dst: VPN}, false, false},
		{"LAN never rerouted", dd, true, true, Packet{LAN: true, App: Direct, Dst: Direct}, false, false},
		{"vpn app to LAN allowed", vd, true, true, Packet{LAN: true, App: VPN}, false, false},
		{"vpn app to LAN forbidden", vd, true, false, Packet{LAN: true, App: VPN}, false, true},
		{"vpn app beats direct dst", vd, true, true, Packet{App: VPN, Dst: Direct}, false, true},
		{"direct app beats vpn dst", vd, true, true, Packet{App: Direct, Dst: VPN}, true, false},
		{"disabled: no rerouting", dd, false, true, Packet{Dst: Direct}, false, false},
		{"disabled: vpn app still enforced", vd, false, true, Packet{App: VPN}, false, true},
		{"disabled: vpn dst still enforced", vd, false, true, Packet{Dst: VPN}, false, true},
		{"disabled: direct app not rerouted", vd, false, true, Packet{App: Direct}, false, false},
	}
	for _, c := range cases {
		d := Decide(c.mode, c.enabled, c.allowLAN, c.p)
		if d.Direct != c.direct || d.RequireVPN != c.reqVPN || d.Reason == "" {
			t.Errorf("%s: got %+v want direct=%v requireVPN=%v", c.name, d, c.direct, c.reqVPN)
		}
	}
}
