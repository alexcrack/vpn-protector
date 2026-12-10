//go:build integration

package integration

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"vpn-protector/internal/appwatch"
	"vpn-protector/internal/blocked"
	"vpn-protector/internal/firewall"
	"vpn-protector/internal/rules"
)

const appHelperEnv = "VPNPROT_APP_HELPER"

// appHelper is a long-running "app": commands on stdin, results on stdout.
//
//	probe ADDR:PORT   probe on a new socket
//	open ADDR:PORT    open a connected UDP socket and keep it
//	send              probe on the kept socket
func appHelper() {
	var kept net.Conn
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		switch {
		case len(f) == 2 && f[0] == "probe":
			fmt.Println(probe(f[1]).String())
		case len(f) == 2 && f[0] == "open":
			c, err := net.Dial("udp", f[1])
			if err != nil {
				fmt.Println("blocked", err)
				continue
			}
			kept = c
			fmt.Println("opened")
		case len(f) == 1 && f[0] == "send":
			fmt.Println(probeOn(kept).String())
		default:
			fmt.Println("bad command")
		}
	}
	os.Exit(0)
}

func probeOn(c net.Conn) result {
	_ = c.SetDeadline(time.Now().Add(700 * time.Millisecond))
	if _, err := c.Write([]byte("ping")); err != nil {
		return result{Blocked: true, Err: err.Error()}
	}
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil {
		return result{Blocked: true, Err: err.Error()}
	}
	f := strings.Fields(string(buf[:n]))
	if len(f) != 2 {
		return result{Blocked: true, Err: "bad reply"}
	}
	return result{Tag: f[0], Src: f[1]}
}

func init() {
	if os.Getenv(appHelperEnv) != "" {
		appHelper()
	}
}

type app struct {
	t   *testing.T
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Scanner
}

// startApp runs the helper inside cgroup cg (as if a launcher had put it
// there) and the lab's host namespace.
func (l *lab) startApp(cg string) *app {
	t := l.t
	dir, err := os.Open(cg)
	must(t, err)
	defer dir.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), appHelperEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(dir.Fd())}
	in, err := cmd.StdinPipe()
	must(t, err)
	out, err := cmd.StdoutPipe()
	must(t, err)
	cmd.Stderr = os.Stderr
	inNS(t, l.host, func() { err = cmd.Start() })
	must(t, err)
	a := &app{t: t, cmd: cmd, in: in, out: bufio.NewScanner(out)}
	t.Cleanup(func() { in.Close(); _ = cmd.Wait() })
	return a
}

func (a *app) do(line string) string {
	a.t.Helper()
	fmt.Fprintln(a.in, line)
	if !a.out.Scan() {
		a.t.Fatalf("helper died (%q): %v", line, a.out.Err())
	}
	return a.out.Text()
}

func (a *app) probe(addr netip.Addr) result {
	return parseResult(a.do("probe " + netip.AddrPortFrom(addr, 7).String()))
}

func cgroupOf(t *testing.T, pid int) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	must(t, err)
	return strings.TrimPrefix(strings.TrimSpace(string(b)), "0::")
}

// waitCgroup polls until pid is in cgroup want.
func waitCgroup(t *testing.T, pid int, want string, within time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	for {
		got := cgroupOf(t, pid)
		if got == want {
			return time.Since(start)
		}
		if time.Since(start) > within {
			t.Fatalf("pid %d in %s, want %s", pid, got, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestAppWatcher(t *testing.T) {
	requireRoot(t)
	l := newLab(t)
	s := newStack(t, l, labConfig(t))
	l.vpnUp()
	s.sync()
	s.apply(nil)

	base := fmt.Sprintf("/vpnprot-itest-%d", os.Getpid())
	unitPath, _, _ := newCgroup(t, base+"/app-org.example.itest-1.scope")
	unit := strings.TrimPrefix(unitPath, "/sys/fs/cgroup")
	vpnChild := unit + "/vpnprot-vpn"
	t.Cleanup(func() { _ = os.Remove(unitPath + "/vpnprot-vpn"); _ = os.Remove(unitPath + "/vpnprot-direct") })

	w := appwatch.New(s.fw, appwatch.Options{Slices: []string{base + "/"}, MaxLevel: firewall.MaxCgroupLevel, Log: testLog})
	conn, err := appwatch.ListenConnector()
	must(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = w.Run(ctx, conn) }()
	t.Cleanup(func() { cancel(); <-done; conn.Close(); _ = w.Close() })
	// SetRules may close sockets: sock_diag works per network namespace.
	setRules := func(apps map[rules.Verdict][]string) {
		inNS(t, l.host, func() { w.SetRules(appwatch.NewMatcher(apps)) })
	}
	exe := filepath.Base(os.Args[0])

	// 1. An app already running when its VPN-only rule is added: moved,
	// its existing socket is closed, new ones go through the VPN.
	a := l.startApp(unitPath)
	l.vpnDown()
	s.sync()
	if got := a.do("open " + netip.AddrPortFrom(tUnmatched.v4, 7).String()); got != "opened" {
		t.Fatal(got)
	}
	l.expectResult("kept socket before the rule", parseResult(a.do("send")), "isp")
	setRules(map[rules.Verdict][]string{rules.VPN: {exe}})
	if got := cgroupOf(t, a.cmd.Process.Pid); got != vpnChild {
		t.Fatalf("running app not moved: %s", got)
	}
	if r := parseResult(a.do("send")); !r.Blocked {
		t.Errorf("kept socket must be closed when the app becomes VPN-only, got %s", r)
	} else {
		t.Logf("kept socket after the rule: %s", r.Err)
	}
	l.expectResult("VPN-only app, VPN down", a.probe(tUnmatched.v4), "blocked")
	checkBlockReport(t, l, w, a, exe)
	l.vpnUp()
	s.sync()
	l.expectResult("VPN-only app to direct destination", a.probe(tDNSDirect.v4), "vpn")

	// 2. A new instance is placed on exec by the process connector.
	l.vpnDown()
	s.sync()
	var took []time.Duration
	for range 5 {
		x := l.startApp(unitPath)
		took = append(took, waitCgroup(t, x.cmd.Process.Pid, vpnChild, 2*time.Second))
	}
	t.Logf("placement after exec (5 launches): %v", took)
	b := l.startApp(unitPath)
	waitCgroup(t, b.cmd.Process.Pid, vpnChild, 2*time.Second)
	l.expectResult("new VPN-only app, VPN down", b.probe(tUnmatched.v4), "blocked")
	if st := w.Stats(); st.Cgroups != 1 || st.LastError != "" {
		t.Errorf("stats %+v", st)
	}

	// 3. Desktop rule instead: processes go home, the unit itself is
	// labeled direct, our child disappears.
	l.vpnUp()
	s.sync()
	setRules(map[rules.Verdict][]string{rules.Direct: {"desktop:org.example.itest"}})
	for _, x := range []*app{a, b} {
		if got := cgroupOf(t, x.cmd.Process.Pid); got != unit {
			t.Errorf("pid %d in %s, want %s", x.cmd.Process.Pid, got, unit)
		}
	}
	if _, err := os.Stat(unitPath + "/vpnprot-vpn"); err == nil {
		t.Error("empty vpn child not removed")
	}
	l.expectResult("desktop direct app", a.probe(tUnmatched.v4), "isp")
	if st := w.Stats(); len(st.Units) != 1 || st.Units[0] != "org.example.itest" {
		t.Errorf("stats %+v", st)
	}

	// 4. No rules: back to normal routing.
	setRules(nil)
	l.expectResult("no app rules", a.probe(tUnmatched.v4), "vpn")

	// 5. Leftovers of a crashed daemon are adopted, then cleaned up.
	setRules(map[rules.Verdict][]string{rules.VPN: {exe}})
	waitCgroup(t, a.cmd.Process.Pid, vpnChild, time.Second)
	w2 := appwatch.New(s.fw, appwatch.Options{Slices: []string{base + "/"}, MaxLevel: firewall.MaxCgroupLevel, Log: testLog})
	must(t, w2.Adopt())
	inNS(t, l.host, func() { w2.SetRules(appwatch.NewMatcher(map[rules.Verdict][]string{rules.VPN: {exe}})) })
	if st := w2.Stats(); st.Cgroups != 1 {
		t.Errorf("adopted: %+v", st)
	}
	cancel()
	<-done
	must(t, w2.Close())
	if got := cgroupOf(t, a.cmd.Process.Pid); got != unit {
		t.Errorf("after Close: %s", got)
	}
}

// checkBlockReport: a packet the kill switch drops is copied to the NFLOG
// group and attributed to the app (and its rule) through its socket's
// cgroup, as the daemon does for the Blocked signal.
func checkBlockReport(t *testing.T, l *lab, w *appwatch.Watcher, a *app, exe string) {
	t.Helper()
	var nf *blocked.NFLog
	var err error
	inNS(t, l.host, func() { nf, err = blocked.ListenNFLog(firewall.NFLogGroup) })
	must(t, err)
	pkts := make(chan []byte, 64)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = nf.Run(ctx, func(p []byte) {
			select {
			case pkts <- slices.Clone(p):
			default:
			}
		}, nil)
	}()
	defer func() { cancel(); <-done; nf.Close() }()

	// A kept socket, so it still exists when we look it up.
	if got := a.do("open " + netip.AddrPortFrom(tUnmatched.v4, 7).String()); got != "opened" {
		t.Fatal(got)
	}
	if r := parseResult(a.do("send")); !r.Blocked {
		t.Fatalf("VPN-only send with the VPN down: %s", r)
	}
	var pkt []byte
	select {
	case pkt = <-pkts:
	case <-time.After(2 * time.Second):
		t.Fatal("no NFLOG copy of the dropped packet")
	}
	f, ok := blocked.ParseFlow(pkt)
	if !ok || f.Dst != tUnmatched.v4 || f.DPort != 7 {
		t.Fatalf("flow %v %v", f, ok)
	}
	var cg uint64
	inNS(t, l.host, func() { cg, _, err = blocked.SocketCgroup(f) }) // sock_diag is per namespace
	must(t, err)
	p, err := (&blocked.CgroupPaths{Root: "/sys/fs/cgroup"}).Path(cg)
	must(t, err)
	ref, ok := w.Describe(p)
	if !ok || ref.Verdict != rules.VPN || ref.Name != exe[:min(len(exe), 15)] || !slices.Equal(ref.Rules, []string{exe}) {
		t.Errorf("block attributed to %+v (%v), cgroup %s", ref, ok, p)
	}
	t.Logf("block report: %s → %s, rules %v", f, ref.Name, ref.Rules)
}
