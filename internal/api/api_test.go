package api

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"vpn-protector/internal/appwatch"
	"vpn-protector/internal/config"
	"vpn-protector/internal/events"
)

var testLog = slog.New(slog.NewTextHandler(io.Discard, nil))

// privateBus starts a dbus-daemon that applies dist/dbus's policy the way
// the system bus does. ownAsMe additionally lets the test user own the name
// (the real policy reserves it for root); trusted lets the test user call
// everything, as the policy does for the vpn-protector group.
func privateBus(t *testing.T, ownAsMe, trusted bool) string {
	t.Helper()
	bin, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("dbus-daemon not installed")
	}
	policy, err := filepath.Abs("../../dist/dbus/org.local.VpnProtector.conf")
	if err != nil {
		t.Fatal(err)
	}
	me, _ := user.Current()
	extra := ""
	if ownAsMe {
		extra = fmt.Sprintf(`<policy user="%s"><allow own="%s"/></policy>`, me.Username, BusName)
	}
	if trusted {
		extra += fmt.Sprintf(`<policy user="%s"><allow send_destination="%s" send_interface="%s"/></policy>`, me.Username, BusName, Interface)
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "bus.conf")
	// The defaults mirror /usr/share/dbus-1/system.conf.
	must(t, os.WriteFile(conf, []byte(fmt.Sprintf(`<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>system</type>
  <listen>unix:path=%s/bus</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow user="*"/>
    <deny own="*"/>
    <deny send_type="method_call"/>
    <allow send_type="signal"/>
    <allow send_requested_reply="true" send_type="method_return"/>
    <allow send_requested_reply="true" send_type="error"/>
    <allow receive_type="method_call"/>
    <allow receive_type="method_return"/>
    <allow receive_type="error"/>
    <allow receive_type="signal"/>
    <allow send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus"/>
    <allow send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus.Introspectable"/>
  </policy>
  <include>%s</include>
  %s
</busconfig>`, dir, policy, extra)), 0o644))

	cmd := exec.Command(bin, "--config-file="+conf, "--nofork", "--print-address")
	stdout, err := cmd.StdoutPipe()
	must(t, err)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	must(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	addr, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("dbus-daemon: %v\n%s", err, stderr.String())
	}
	return strings.TrimSpace(addr)
}

func connect(t *testing.T, addr string) *dbus.Conn {
	t.Helper()
	c, err := dbus.Connect(addr)
	must(t, err)
	t.Cleanup(func() { c.Close() })
	return c
}

type fakeBackend struct {
	mu      sync.Mutex
	cfg     *config.Config
	changes []string
	log     *events.Log
	onCfg   func()
}

func (f *fakeBackend) Status() Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	return Status{Version: "test", Enabled: f.cfg.Enabled, Mode: string(f.cfg.Mode), Rules: len(f.cfg.Rules), Problems: []string{}}
}

func (f *fakeBackend) Processes() ([]appwatch.ProcInfo, error) {
	return []appwatch.ProcInfo{{Comm: "bash", Exe: "/usr/bin/bash", User: "u", PIDs: []int{1}, Verdict: "none"}}, nil
}

func (f *fakeBackend) Config() *config.Config {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cfg.Clone()
}

func (f *fakeBackend) Update(who, what string, fn func(*config.Config) error) error {
	f.mu.Lock()
	c := f.cfg.Clone()
	if err := fn(c); err != nil {
		f.mu.Unlock()
		return err
	}
	if err := c.Normalize(); err != nil {
		f.mu.Unlock()
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	f.cfg = c
	f.changes = append(f.changes, who+": "+what)
	hook := f.onCfg
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	return nil
}

func (f *fakeBackend) changeLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.changes...)
}

func (f *fakeBackend) Events(since uint64) []events.Event { return f.log.Since(since) }

func (f *fakeBackend) RefreshGeoIP() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.changes = append(f.changes, "geoip refresh")
	return nil
}

func TestClaimDeniedForNonRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	addr := privateBus(t, false, false)
	err := Claim(connect(t, addr))
	var ce *ClaimError
	if !errors.As(err, &ce) || !strings.Contains(err.Error(), "policy") {
		t.Fatalf("want policy ClaimError, got %v", err)
	}
}

func TestAPI(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	addr := privateBus(t, true, true)
	srvConn := connect(t, addr)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// A client before the daemon runs.
	cl := NewClient(connect(t, addr))
	if _, err := cl.Status(ctx); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("no daemon: %v", err)
	}
	notes, err := cl.Watch(ctx)
	must(t, err)

	must(t, Claim(srvConn))
	if err := Claim(connect(t, addr)); err == nil || !strings.Contains(err.Error(), "already") {
		t.Fatalf("second instance: %v", err)
	}
	evlog := events.New(100)
	be := &fakeBackend{cfg: config.Default(), log: evlog}
	srv, err := Export(srvConn, be, testLog, func(uint32) bool { return true })
	must(t, err)
	be.mu.Lock()
	be.onCfg = func() { srv.EmitConfigChanged(); srv.EmitStatus(be.Status()) }
	be.mu.Unlock()
	evlog.Subscribe(srv.EmitEvent)

	st, err := cl.Status(ctx)
	if err != nil || st.Version != "test" || st.Mode != "vpn-default" || !st.Enabled {
		t.Fatalf("status %+v %v", st, err)
	}
	if ok, err := cl.CanModify(ctx); err != nil || !ok {
		t.Fatalf("CanModify = %v, %v", ok, err)
	}

	// Mutations.
	must(t, cl.SetMode(ctx, config.ModeDirectDefault))
	must(t, cl.SetEnabled(ctx, false))
	must(t, cl.AddRule(ctx, config.Rule{Type: config.RuleDomain, Value: "Example.ORG.", Action: config.ActionVPN, Enabled: true}))
	c, err := cl.Config(ctx)
	must(t, err)
	if c.Mode != config.ModeDirectDefault || c.Enabled || !hasRule(c, "domain:example.org", config.ActionVPN) {
		t.Fatalf("config after changes: mode=%s enabled=%v rules=%v", c.Mode, c.Enabled, c.Rules)
	}
	must(t, cl.RemoveRule(ctx, config.RuleDomain, "example.org"))
	if c, _ = cl.Config(ctx); hasRule(c, "domain:example.org", config.ActionVPN) {
		t.Fatal("rule not removed")
	}
	me, _ := user.Current()
	if ch := be.changeLog(); len(ch) != 4 || !strings.HasPrefix(ch[0], me.Username+" (uid ") || !strings.HasSuffix(ch[0], "set mode direct-default") {
		t.Fatalf("change log %q", ch)
	}

	// Invalid requests.
	for name, err := range map[string]error{
		"mode":        cl.SetMode(ctx, "fast"),
		"rule":        cl.AddRule(ctx, config.Rule{Type: config.RuleCIDR, Value: "300.1.1.1/8", Action: config.ActionDirect}),
		"remove":      cl.RemoveRule(ctx, config.RuleDomain, "never.added"),
		"config":      cl.SetConfig(ctx, []byte(`{"mode":"vpn-default","bogus":1}`)),
		"config json": cl.SetConfig(ctx, []byte(`{`)),
	} {
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want ErrInvalid, got %v", name, err)
		}
	}
	if len(be.changeLog()) != 4 { // RefreshGeoIP below adds one more
		t.Fatal("invalid requests must not change the config")
	}
	if ps, err := cl.Processes(ctx); err != nil || len(ps) != 1 || ps[0].Comm != "bash" {
		t.Errorf("Processes: %+v %v", ps, err)
	}
	must(t, cl.RefreshGeoIP(ctx))
	if ch := be.changeLog(); ch[len(ch)-1] != "geoip refresh" {
		t.Errorf("RefreshGeoIP not forwarded: %q", ch)
	}

	// SetConfig round trip.
	c.Rules = c.Rules[:1]
	b, _ := c.Marshal()
	must(t, cl.SetConfig(ctx, b))
	if got, _ := cl.Config(ctx); len(got.Rules) != 1 || len(be.changeLog()) != 6 {
		t.Fatalf("SetConfig: %d rules", len(got.Rules))
	}

	// Events and signals.
	slog.New(evlog.Handler(slog.DiscardHandler, slog.LevelInfo)).Info("VPN connected", "interfaces", []string{"outline0"})
	evs, err := cl.Events(ctx, 0)
	if err != nil || len(evs) != 1 || evs[0].Message != "VPN connected" {
		t.Fatalf("events %v %v", evs, err)
	}

	srv.EmitBlocked(Blocked{Kind: "app", Name: "telegram-desktop", Count: 3})
	var gotStatus, gotEvent, gotCfg, gotOwner, gotStopped, gotBlocked bool
	srvConn.Close() // daemon exits
	deadline := time.After(5 * time.Second)
	for !(gotStatus && gotEvent && gotCfg && gotOwner && gotStopped && gotBlocked) {
		select {
		case n := <-notes:
			switch {
			case n.Status != nil:
				gotStatus = true
			case n.Event != nil:
				gotEvent = n.Event.Message == "VPN connected"
			case n.ConfigChanged:
				gotCfg = true
			case n.Blocked != nil:
				gotBlocked = n.Blocked.Name == "telegram-desktop" && n.Blocked.Count == 3
			case n.OwnerChanged && n.Running:
				gotOwner = true
			case n.OwnerChanged && !n.Running:
				gotStopped = true
			}
		case <-deadline:
			t.Fatalf("signals: status=%v event=%v config=%v started=%v stopped=%v blocked=%v", gotStatus, gotEvent, gotCfg, gotOwner, gotStopped, gotBlocked)
		}
	}
}

func TestPolicyRestrictsInterfaces(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	addr := privateBus(t, true, false)
	srv := connect(t, addr)
	must(t, Claim(srv))
	_, err := Export(srv, &fakeBackend{cfg: config.Default(), log: events.New(1)}, testLog, nil)
	must(t, err)
	obj := connect(t, addr).Object(BusName, Path)

	var xml string
	must(t, obj.Call("org.freedesktop.DBus.Introspectable.Introspect", 0).Store(&xml))
	for _, m := range []string{`name="GetStatus"`, `name="StatusChanged"`, `type="t"`} {
		if !strings.Contains(xml, m) {
			t.Errorf("introspection lacks %s", m)
		}
	}
	err = obj.Call("org.freedesktop.DBus.Properties.GetAll", 0, Interface).Err
	var de dbus.Error
	if !errors.As(err, &de) || de.Name != "org.freedesktop.DBus.Error.AccessDenied" {
		t.Fatalf("interfaces outside the policy must be denied, got %v", err)
	}
}

// TestAccess: reading is open; changing needs the group, refused by the
// bus policy and, should the policy let it through, by the daemon.
func TestAccess(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, tc := range []struct {
		name          string
		trustedByBus  bool
		daemonAllows  bool
		wantCanModify bool
	}{
		{"not in group", false, false, false},
		{"stale policy lets it through", true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := privateBus(t, true, tc.trustedByBus)
			srv := connect(t, addr)
			must(t, Claim(srv))
			be := &fakeBackend{cfg: config.Default(), log: events.New(1)}
			_, err := Export(srv, be, testLog, func(uint32) bool { return tc.daemonAllows })
			must(t, err)
			cl := NewClient(connect(t, addr))
			if _, err := cl.Status(ctx); err != nil {
				t.Errorf("reading must be open: %v", err)
			}
			if _, err := cl.Config(ctx); err != nil {
				t.Errorf("reading the config must be open: %v", err)
			}
			if _, err := cl.Events(ctx, 0); err != nil {
				t.Errorf("reading events must be open: %v", err)
			}
			if ok, err := cl.CanModify(ctx); err != nil || ok != tc.wantCanModify {
				t.Errorf("CanModify = %v, %v", ok, err)
			}
			for name, err := range map[string]error{
				"SetEnabled":   cl.SetEnabled(ctx, false),
				"SetMode":      cl.SetMode(ctx, config.ModeDirectDefault),
				"AddRule":      cl.AddRule(ctx, config.Rule{Type: config.RuleDomain, Value: "x.org", Action: config.ActionVPN, Enabled: true}),
				"RemoveRule":   cl.RemoveRule(ctx, config.RuleDomain, "x.org"),
				"SetConfig":    cl.SetConfig(ctx, []byte(`{}`)),
				"RefreshGeoIP": cl.RefreshGeoIP(ctx),
			} {
				if !errors.Is(err, ErrAccessDenied) {
					t.Errorf("%s: want ErrAccessDenied, got %v", name, err)
				}
			}
			if len(be.changeLog()) != 0 {
				t.Errorf("refused calls changed something: %q", be.changeLog())
			}
		})
	}
}

func TestGroupMember(t *testing.T) {
	if !GroupMember("no-such-group-vpnprot")(0) {
		t.Error("root is always allowed")
	}
	me, _ := user.Current()
	uid, _ := strconv.ParseUint(me.Uid, 10, 32)
	// Package builds run the tests as root, who is always allowed: check
	// the denial with an unprivileged uid.
	other := uint32(uid)
	if other == 0 {
		other = 65534 // nobody
	}
	if GroupMember("no-such-group-vpnprot")(other) {
		t.Error("missing group allows nobody but root")
	}
	g, err := user.LookupGroupId(me.Gid)
	if err != nil {
		t.Skip(err)
	}
	if uid != 0 && !GroupMember(g.Name)(uint32(uid)) {
		t.Errorf("primary group %s must count", g.Name)
	}
}

func hasRule(c *config.Config, key string, a config.Action) bool {
	for _, r := range c.Rules {
		if r.Key() == key && r.Action == a {
			return true
		}
	}
	return false
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
