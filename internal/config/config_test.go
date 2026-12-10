package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultIsValid(t *testing.T) {
	c := Default()
	if err := c.Normalize(); err != nil {
		t.Fatalf("default config invalid: %v", err)
	}
}

func TestNormalizeDomain(t *testing.T) {
	good := map[string]string{"*.Example.COM.": "example.com", ".by": "by", " youtube.com ": "youtube.com", "xn--p1ai": "xn--p1ai", "_dmarc.x.org": "_dmarc.x.org"}
	for in, want := range good {
		got, err := NormalizeDomain(in)
		if err != nil || got != want {
			t.Errorf("NormalizeDomain(%q) = %q,%v want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "*", "a..b", "exa mple.com", "http://x.com", "рф", "-a.com", "a-.com", strings.Repeat("a", 64) + ".com"} {
		if _, err := NormalizeDomain(bad); err == nil {
			t.Errorf("NormalizeDomain(%q) expected error", bad)
		}
	}
}

func TestNormalizeCIDR(t *testing.T) {
	for in, want := range map[string]string{
		"10.1.2.3/8": "10.0.0.0/8", "8.8.8.8": "8.8.8.8/32", "2001:db8::1/32": "2001:db8::/32",
		"::ffff:1.2.3.4": "1.2.3.4/32", "::ffff:10.0.0.0/104": "10.0.0.0/8",
	} {
		got, err := NormalizeCIDR(in)
		if err != nil || got != want {
			t.Errorf("NormalizeCIDR(%q) = %q,%v want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "1.2.3", "0.0.0.0/0", "::/0", "1.2.3.4/33", "fe80::1%eth0"} {
		if _, err := NormalizeCIDR(bad); err == nil {
			t.Errorf("NormalizeCIDR(%q) expected error", bad)
		}
	}
}

func TestNormalizeUpstream(t *testing.T) {
	for in, want := range map[string]string{
		"1.1.1.1":                    "udp://1.1.1.1:53",
		"udp://9.9.9.9:5353":         "udp://9.9.9.9:5353",
		"tls://1.1.1.1":              "tls://1.1.1.1:853",
		"TLS://[2606:4700::1111]":    "tls://[2606:4700::1111]:853",
		"https://1.1.1.1/dns-query":  "https://1.1.1.1/dns-query",
		"https://8.8.8.8":            "https://8.8.8.8/dns-query",
		"https://[2606:4700::1111]/": "https://[2606:4700::1111]/",
	} {
		got, err := NormalizeUpstream(in)
		if err != nil || got != want {
			t.Errorf("NormalizeUpstream(%q) = %q,%v want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"dns.google", "https://dns.google/dns-query", "tcp://1.1.1.1", "udp://1.1.1.1:0", "tls://1.1.1.1/x", "https://u:p@1.1.1.1/"} {
		if _, err := NormalizeUpstream(bad); err == nil {
			t.Errorf("NormalizeUpstream(%q) expected error", bad)
		}
	}
}

func TestNormalizeMisc(t *testing.T) {
	if c, err := NormalizeCountry(" by "); err != nil || c != "BY" {
		t.Errorf("country: %q %v", c, err)
	}
	for _, bad := range []string{"RUS", "1A", ""} {
		if _, err := NormalizeCountry(bad); err == nil {
			t.Errorf("NormalizeCountry(%q) expected error", bad)
		}
	}
	if a, err := NormalizeApp("/opt/app/../app/bin/x"); err != nil || a != "/opt/app/bin/x" {
		t.Errorf("app: %q %v", a, err)
	}
	if _, err := NormalizeApp("bin/x"); err == nil {
		t.Error("relative app path must be rejected")
	}
	for in, want := range map[string]string{
		" desktop: org.telegram.desktop ": "desktop:org.telegram.desktop",
		"script:myapp.py":                 "script:myapp.py",
		"script:/opt/x/../x/run.py":       "script:/opt/x/run.py",
		"telegram-desktop":                "telegram-desktop",
	} {
		if got, err := NormalizeApp(in); err != nil || got != want {
			t.Errorf("NormalizeApp(%q) = %q %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"desktop:", "desktop:a b", "script:", "script:rel/x.py"} {
		if _, err := NormalizeApp(bad); err == nil {
			t.Errorf("NormalizeApp(%q) must fail", bad)
		}
	}
	if _, err := NormalizeHostPort("127.0.0.1", 0); err == nil {
		t.Error("listen without port must be rejected")
	}
	for _, bad := range []string{"", "*", "very-long-interface-name", "a b", "w*g"} {
		if _, err := NormalizeIfPattern(bad); err == nil {
			t.Errorf("NormalizeIfPattern(%q) expected error", bad)
		}
	}
}

func TestMatchIf(t *testing.T) {
	p := []string{"wg*", "outline*", "tun0"}
	for name, want := range map[string]bool{"wg0": true, "outline0": true, "outline-tun0": true, "tun0": true, "tun1": false, "wlp0s20f3": false} {
		if MatchIf(p, name) != want {
			t.Errorf("MatchIf(%q) != %v", name, want)
		}
	}
}

func TestParse(t *testing.T) {
	c, err := Parse([]byte(`{"mode":"direct-default","rules":[{"type":"domain","value":"*.Example.org","action":"vpn","enabled":true}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != ModeDirectDefault || len(c.Rules) != 1 || c.Rules[0].Value != "example.org" || c.Version != SchemaVersion {
		t.Fatalf("unexpected %+v", c)
	}
	if c.DNS.Listen != "127.0.0.1:5300" {
		t.Fatal("absent fields must keep defaults")
	}

	bad := map[string]string{
		"unknown field":    `{"enabeld":true}`,
		"bad mode":         `{"mode":"split"}`,
		"fwmark 0":         `{"routing":{"fwmark":0}}`,
		"table main":       `{"routing":{"table":254}}`,
		"duplicate rule":   `{"rules":[{"type":"domain","value":"a.com","action":"vpn"},{"type":"domain","value":"A.com.","action":"direct"}]}`,
		"bad action":       `{"rules":[{"type":"domain","value":"a.com","action":"block"}]}`,
		"bad type":         `{"rules":[{"type":"regex","value":"a","action":"vpn"}]}`,
		"no upstreams":     `{"dns":{"upstreams":[]}}`,
		"future version":   `{"version":99}`,
		"bad dns route":    `{"dns":{"direct_route":"tor"}}`,
		"trailing garbage": `{"enabled":true} x`,
	}
	for name, js := range bad {
		if _, err := Parse([]byte(js)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestRuleUpsertRemove(t *testing.T) {
	c := Default()
	n := len(c.Rules)
	r, err := c.UpsertRule(Rule{Type: RuleDomain, Value: "*.Example.org", Action: ActionVPN, Enabled: true})
	if err != nil || r.Value != "example.org" || len(c.Rules) != n+1 {
		t.Fatalf("upsert new: %v %v %d", r, err, len(c.Rules))
	}
	if _, err := c.UpsertRule(Rule{Type: RuleDomain, Value: "example.org", Action: ActionDirect, Enabled: true}); err != nil || len(c.Rules) != n+1 || c.Rules[n].Action != ActionDirect {
		t.Fatalf("upsert existing must replace: %v %+v", err, c.Rules[n])
	}
	if _, err := c.UpsertRule(Rule{Type: RuleCIDR, Value: "nope", Action: ActionDirect}); err == nil {
		t.Fatal("invalid rule must be rejected")
	}
	if ok, err := c.RemoveRule(RuleDomain, ".EXAMPLE.org"); !ok || err != nil || len(c.Rules) != n {
		t.Fatalf("remove: %v %v", ok, err)
	}
	if ok, _ := c.RemoveRule(RuleDomain, "example.org"); ok {
		t.Fatal("second remove must report false")
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "config.json")
	c := Default()
	if _, err := c.UpsertRule(Rule{Type: RuleApp, Value: "telegram-desktop", Action: ActionVPN, Enabled: true, Comment: "kill switch"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Save(p); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("stat: %v %v", fi, err)
	}
	l, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := c.Marshal()
	b, _ := l.Marshal()
	if string(a) != string(b) {
		t.Fatalf("round trip mismatch:\n%s\n---\n%s", a, b)
	}
	if entries, _ := os.ReadDir(filepath.Dir(p)); len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err != nil {
		t.Fatal("missing file must yield defaults")
	}
	cl := l.Clone()
	cl.Rules[0].Value = "changed"
	if l.Rules[0].Value == "changed" {
		t.Fatal("Clone must deep-copy")
	}
}
