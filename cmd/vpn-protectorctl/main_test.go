package main

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"vpn-protector/internal/api"
	"vpn-protector/internal/appwatch"
	"vpn-protector/internal/config"
	"vpn-protector/internal/events"
	"vpn-protector/internal/geoip"
	"vpn-protector/internal/vpnstate"
)

var t0 = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

type fake struct {
	cfg   *config.Config
	calls []string
	evs   []events.Event
	notes chan api.Notification
	err   error
	geo   api.GeoIPStatus
	// onRefresh simulates the daemon finishing a download.
	onRefresh func()
}

func (f *fake) Status(context.Context) (api.Status, error) {
	return api.Status{
		Version: "v1", Started: t0.Add(-90 * time.Minute), Enabled: true, Mode: "vpn-default", Rules: 3,
		Network: &vpnstate.State{VPNActive: true, VPNs: []vpnstate.VPN{{Name: "outline0", Active: true}},
			Uplink4: &vpnstate.Uplink{Name: "wlp0s20f3", Gateway: netip.MustParseAddr("192.168.10.1"), Metric: 600}, Warnings: []string{}},
		DNS:      api.DNSStatus{Listen: "127.0.0.1:5300", Server: "192.0.0.8:5300", Link: "vpnprot0", Resolved: true, Guard: true, Upstreams: []string{"https://1.1.1.1/dns-query"}, Queries: 12, LastQuery: t0.Add(-5 * time.Second), LearnedDirect: 4},
		GeoIP:    f.geo,
		Apps:     api.AppsStatus{Rules: 2, Watching: true, Stats: appwatch.Stats{Cgroups: 3, Units: []string{"org.telegram.desktop"}}},
		Problems: []string{"something odd"},
	}, f.err
}
func (f *fake) Config(context.Context) (*config.Config, error) { return f.cfg.Clone(), f.err }
func (f *fake) SetConfig(_ context.Context, b []byte) error {
	f.calls = append(f.calls, fmt.Sprintf("SetConfig %d bytes", len(b)))
	return f.err
}
func (f *fake) SetEnabled(_ context.Context, on bool) error {
	f.calls = append(f.calls, fmt.Sprint("SetEnabled ", on))
	return f.err
}
func (f *fake) SetMode(_ context.Context, m config.Mode) error {
	f.calls = append(f.calls, "SetMode "+string(m))
	return f.err
}
func (f *fake) AddRule(_ context.Context, r config.Rule) error {
	f.calls = append(f.calls, fmt.Sprintf("AddRule %s %s %v %q", r.Key(), r.Action, r.Enabled, r.Comment))
	return f.err
}
func (f *fake) RemoveRule(_ context.Context, t config.RuleType, v string) error {
	f.calls = append(f.calls, fmt.Sprintf("RemoveRule %s %s", t, v))
	return f.err
}
func (f *fake) Events(context.Context, uint64) ([]events.Event, error) { return f.evs, f.err }
func (f *fake) RefreshGeoIP(context.Context) error {
	f.calls = append(f.calls, "RefreshGeoIP")
	if f.onRefresh != nil {
		f.onRefresh()
	}
	return f.err
}
func (f *fake) Processes(context.Context) ([]appwatch.ProcInfo, error) {
	return []appwatch.ProcInfo{
		{Comm: "bash", Exe: "/usr/bin/bash", AppID: "org.kde.yakuake", User: "alex", PIDs: []int{1, 2}, Verdict: "none"},
		{Comm: "python3", Exe: "/usr/bin/python3.13", Script: "/opt/x/run.py", User: "alex", PIDs: []int{3}, Verdict: "vpn"},
	}, f.err
}

func (f *fake) Watch(context.Context) (<-chan api.Notification, error) {
	return f.notes, f.err
}

func runCtl(t *testing.T, f *fake, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	e := env{
		stdin: strings.NewReader(stdin), stdout: &out, stderr: &errb, now: func() time.Time { return t0 },
		dial: func() (daemonAPI, func(), error) { return f, func() {}, nil },
	}
	code := run(context.Background(), args, e)
	return code, out.String(), errb.String()
}

func TestCommands(t *testing.T) {
	f := &fake{cfg: config.Default()}
	cases := []struct {
		args []string
		call string
		out  string
	}{
		{[]string{"add", "domain", "Example.org", "direct", "--comment", "my note"}, `AddRule domain:example.org direct true "my note"`, "saved"},
		{[]string{"add", "--disabled", "cidr", "10.1.0.0/16", "vpn"}, `AddRule cidr:10.1.0.0/16 vpn false ""`, "saved"},
		{[]string{"remove", "domain", "example.org"}, "RemoveRule domain example.org", "removed"},
		{[]string{"mode", "direct-default"}, "SetMode direct-default", "mode: direct-default"},
		{[]string{"disable"}, "SetEnabled false", "still enforced"},
		{[]string{"enable"}, "SetEnabled true", "enabled"},
	}
	for _, c := range cases {
		f.calls = nil
		code, out, errOut := runCtl(t, f, "", c.args...)
		if code != 0 || len(f.calls) != 1 || f.calls[0] != c.call || !strings.Contains(out, c.out) {
			t.Errorf("%v: code=%d calls=%q out=%q err=%q", c.args, code, f.calls, out, errOut)
		}
	}
}

func TestUsageAndErrors(t *testing.T) {
	f := &fake{cfg: config.Default()}
	for _, args := range [][]string{{}, {"bogus"}, {"add", "domain", "x"}, {"mode"}, {"enable", "now"}, {"log", "--nope"}, {"config", "get"}} {
		if code, _, _ := runCtl(t, f, "", args...); code != 2 {
			t.Errorf("%v: code %d, want 2", args, code)
		}
	}
	// Local validation: nothing is sent.
	if code, _, errOut := runCtl(t, f, "", "add", "cidr", "1.2.3.4/40", "direct"); code != 1 || len(f.calls) != 0 || errOut == "" {
		t.Errorf("invalid rule: code=%d calls=%v", code, f.calls)
	}
	if code, _, _ := runCtl(t, f, "{", "config", "set", "-"); code != 1 || len(f.calls) != 0 {
		t.Error("invalid config must not be sent")
	}
	f.err = api.ErrNotRunning
	if code, _, errOut := runCtl(t, f, "", "status"); code != 1 || !strings.Contains(errOut, "not running") {
		t.Errorf("daemon down: %d %q", code, errOut)
	}
}

func TestStatusAndRules(t *testing.T) {
	f := &fake{cfg: config.Default()}
	_, out, _ := runCtl(t, f, "", "status")
	for _, want := range []string{"up 1h30m0s", "ENABLED, mode vpn-default, 3 rules", "system DNS → proxy 192.0.0.8:5300 on vpnprot0 (guard on)",
		"12 queries, 0 failures, last 5s ago; learned 4 direct", "CONNECTED (outline0)", "wlp0s20f3 via 192.168.10.1", "! something odd"} {
		if !strings.Contains(out, want) {
			t.Errorf("status lacks %q:\n%s", want, out)
		}
	}
	_, out, _ = runCtl(t, f, "", "status", "--json")
	if !strings.Contains(out, `"learned_direct": 4`) {
		t.Errorf("json status:\n%s", out)
	}
	_, out, _ = runCtl(t, f, "", "rules")
	if !strings.Contains(out, "TYPE") || !strings.Contains(out, "youtube.com") {
		t.Errorf("rules:\n%s", out)
	}
	_, out, _ = runCtl(t, f, "", "config")
	if c, err := config.Parse([]byte(out)); err != nil || len(c.Rules) != len(f.cfg.Rules) {
		t.Errorf("config output does not parse: %v", err)
	}
	b, _ := f.cfg.Marshal()
	if code, _, _ := runCtl(t, f, string(b), "config", "set", "-"); code != 0 || f.calls[0] != fmt.Sprintf("SetConfig %d bytes", len(b)) {
		t.Errorf("config set: %v", f.calls)
	}
}

func TestLogFollow(t *testing.T) {
	ev := func(id uint64, msg string) events.Event {
		return events.Event{ID: id, Time: t0, Level: "INFO", Message: msg, Attrs: map[string]any{"interfaces": []any{"outline0", "wg0"}, "by": "alex (uid 1000)"}}
	}
	f := &fake{evs: []events.Event{ev(1, "a"), ev(2, "b"), ev(3, "VPN connected")}, notes: make(chan api.Notification, 8)}
	_, out, _ := runCtl(t, f, "", "log", "-n", "1")
	if strings.Count(out, "\n") != 1 || !strings.Contains(out, `VPN connected by="alex (uid 1000)" interfaces=outline0,wg0`) {
		t.Fatalf("log -n 1:\n%s", out)
	}

	f.notes <- api.Notification{Event: ptr(ev(3, "duplicate of backfill"))}
	f.notes <- api.Notification{Event: ptr(ev(4, "new"))}
	f.notes <- api.Notification{OwnerChanged: true, Running: false}
	f.notes <- api.Notification{OwnerChanged: true, Running: true}
	f.notes <- api.Notification{Event: ptr(ev(1, "after restart"))}
	close(f.notes)
	code, out, errOut := runCtl(t, f, "", "log", "-f", "-n", "0")
	if code != 0 {
		t.Fatalf("log -f exit code %d", code)
	}
	if strings.Contains(out, "duplicate") || !strings.Contains(out, " new") || !strings.Contains(out, "after restart") ||
		!strings.Contains(errOut, "stopped") || !strings.Contains(errOut, "started") {
		t.Fatalf("follow:\nout=%s\nerr=%s", out, errOut)
	}
}

func ptr[T any](v T) *T { return &v }

func TestApps(t *testing.T) {
	f := &fake{cfg: config.Default()}
	_, out, _ := runCtl(t, f, "", "apps")
	for _, want := range []string{"ROUTE", "/usr/bin/bash", "org.kde.yakuake", "vpn    /usr/bin/python3.13", "/opt/x/run.py"} {
		if !strings.Contains(out, want) {
			t.Errorf("apps lacks %q:\n%s", want, out)
		}
	}
	if _, out, _ = runCtl(t, f, "", "apps", "RUN.PY"); strings.Contains(out, "bash") || !strings.Contains(out, "python3") {
		t.Errorf("filter:\n%s", out)
	}
	if _, out, _ = runCtl(t, f, "", "status"); !strings.Contains(out, "2 rules, 3 app cgroups; desktop apps: org.telegram.desktop") {
		t.Errorf("status lacks apps line:\n%s", out)
	}
}

func TestGeoIP(t *testing.T) {
	f := &fake{cfg: config.Default(), notes: make(chan api.Notification, 4)}
	f.geo = api.GeoIPStatus{
		Updated: t0.Add(-50 * time.Hour), LastAttempt: t0.Add(-50 * time.Hour), NextRefresh: t0.Add(118 * time.Hour),
		Sources: []geoip.SourceInfo{
			{URL: "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest", Fetched: t0.Add(-50 * time.Hour), Records: 127993},
			{URL: "https://ftp.arin.net/x/delegated-arin-extended-latest", Fetched: t0.Add(-50 * time.Hour), Records: 89032, Error: "HTTP 503"},
		},
		Countries: []api.CountryStatus{{Code: "BY", Action: "direct", V4: 107, V6: 32}, {Code: "XX", Action: "vpn", Missing: true}},
	}
	_, out, _ := runCtl(t, f, "", "geoip")
	for _, want := range []string{"(2d old)", "BY  direct  107 IPv4 / 32 IPv6 prefixes", "XX  vpn     NO DATA", "delegated-ripencc-extended-latest", "127993 records", "FAILED: HTTP 503"} {
		if !strings.Contains(out, want) {
			t.Errorf("geoip lacks %q:\n%s", want, out)
		}
	}
	if _, out, _ = runCtl(t, f, "", "status"); !strings.Contains(out, "countries in rules: BY, XX") {
		t.Errorf("status lacks GeoIP line:\n%s", out)
	}

	// refresh: the daemon reports refreshing, then a newer attempt.
	f.onRefresh = func() {
		g := f.geo
		g.Refreshing = true
		f.notes <- api.Notification{Status: &api.Status{GeoIP: g}}
		g.Refreshing, g.LastAttempt, g.Updated = false, t0, t0
		g.Sources = []geoip.SourceInfo{g.Sources[0]}
		g.Sources[0].Fetched = t0
		f.notes <- api.Notification{Event: &events.Event{Message: "unrelated"}}
		f.notes <- api.Notification{Status: &api.Status{GeoIP: g}}
	}
	code, out, errOut := runCtl(t, f, "", "geoip", "refresh")
	if code != 0 || !strings.Contains(errOut, "downloading") || !strings.Contains(out, "0s old") || f.calls[len(f.calls)-1] != "RefreshGeoIP" {
		t.Fatalf("refresh: code=%d out=%s err=%s", code, out, errOut)
	}
}
