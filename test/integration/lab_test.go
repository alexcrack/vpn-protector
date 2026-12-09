//go:build integration

// Package integration runs the kernel-facing components (nftables, policy
// routing, rp_filter, cgroup matching) against real kernels in throw-away
// network namespaces. It never touches the host's own network namespace.
//
// Run with: make test-integration (builds as you, runs the binary via sudo).
package integration

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"vpn-protector/internal/netwatch"
	"vpn-protector/internal/routing"
	"vpn-protector/internal/vpnstate"
)

const helperEnv = "VPNPROT_HELPER_TARGET"

func TestMain(m *testing.M) {
	if target := os.Getenv(helperEnv); target != "" {
		// Child process placed in a cgroup by the test: probe and report.
		fmt.Println(probe(target).String())
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("integration tests need root: run `make test-integration`")
	}
}

// inNS runs fn on a thread switched into ns.
func inNS(t *testing.T, ns netns.NsHandle, fn func()) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer orig.Close()
	if err := netns.Set(ns); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := netns.Set(orig); err != nil {
			panic(err) // the thread would stay in the wrong namespace
		}
	}()
	fn()
}

func newNS(t *testing.T) netns.NsHandle {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer orig.Close()
	ns, err := netns.New() // also switches the thread
	if err != nil {
		t.Fatal(err)
	}
	if err := netns.Set(orig); err != nil {
		panic(err)
	}
	t.Cleanup(func() { ns.Close() })
	return ns
}

// nsSysctl reads/writes /proc/sys from inside a namespace.
type nsSysctl struct {
	t  *testing.T
	ns netns.NsHandle
}

func (s nsSysctl) Get(key string) (v string, err error) {
	inNS(s.t, s.ns, func() { v, err = routing.ProcSysctl{}.Get(key) })
	return
}

func (s nsSysctl) Set(key, value string) (err error) {
	inNS(s.t, s.ns, func() { err = routing.ProcSysctl{}.Set(key, value) })
	return
}

// Addresses used by the lab.
var (
	hostPhys4, hostPhys6 = netip.MustParseAddr("192.168.50.2"), netip.MustParseAddr("fd50::2")
	ispGw4, ispGw6       = netip.MustParseAddr("192.168.50.1"), netip.MustParseAddr("fd50::1")
	hostVPN4, hostVPN6   = netip.MustParseAddr("10.99.0.2"), netip.MustParseAddr("fd99::2")
	vpnGw4, vpnGw6       = netip.MustParseAddr("10.99.0.1"), netip.MustParseAddr("fd99::1")
)

// Targets: one per rule kind, each with an IPv4 and an IPv6 address.
type target struct {
	name   string
	v4, v6 netip.Addr
}

var (
	tUnmatched = target{"unmatched", netip.MustParseAddr("198.51.100.10"), netip.MustParseAddr("2001:db8:100::10")}
	tDNSDirect = target{"dns-direct", netip.MustParseAddr("198.51.100.11"), netip.MustParseAddr("2001:db8:100::11")}
	tNetDirect = target{"net-direct", netip.MustParseAddr("203.0.113.5"), netip.MustParseAddr("2001:db8:200::5")}
	tDNSVPN    = target{"dns-vpn", netip.MustParseAddr("198.51.100.13"), netip.MustParseAddr("2001:db8:100::13")}
	tNetVPN    = target{"net-vpn", netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("2001:db8:300::7")}
	allTargets = []target{tUnmatched, tDNSDirect, tNetDirect, tDNSVPN, tNetVPN}
)

type lab struct {
	t              *testing.T
	host, isp, vpn netns.NsHandle
	hh, ih, vh     *netlink.Handle
	phys, tun      netlink.Link // host side
	sys            nsSysctl
}

func newLab(t *testing.T) *lab {
	t.Helper()
	l := &lab{t: t, host: newNS(t), isp: newNS(t), vpn: newNS(t)}
	var err error
	for _, x := range []struct {
		ns netns.NsHandle
		h  **netlink.Handle
	}{{l.host, &l.hh}, {l.isp, &l.ih}, {l.vpn, &l.vh}} {
		if *x.h, err = netlink.NewHandleAt(x.ns); err != nil {
			t.Fatal(err)
		}
		h := *x.h
		t.Cleanup(h.Close)
		lo, _ := h.LinkByName("lo")
		must(t, h.LinkSetUp(lo))
	}
	l.sys = nsSysctl{t, l.host}

	l.phys = l.veth("eth0", l.isp, "isp0", hostPhys4, hostPhys6, ispGw4, ispGw6, l.ih)
	l.tun = l.veth("wgtest0", l.vpn, "vpn0", hostVPN4, hostVPN6, vpnGw4, vpnGw6, l.vh)

	// Physical default route, like DHCP on Wi-Fi.
	l.route(l.phys, "0.0.0.0/0", ispGw4, 600)
	l.route(l.phys, "::/0", ispGw6, 600)

	// "Internet" addresses exist behind both uplinks, so the replying server
	// reveals the path taken.
	for _, peer := range []struct {
		ns  netns.NsHandle
		h   *netlink.Handle
		tag string
	}{{l.isp, l.ih, "isp"}, {l.vpn, l.vh, "vpn"}} {
		lo, _ := peer.h.LinkByName("lo")
		for _, tg := range allTargets {
			for _, a := range []netip.Addr{tg.v4, tg.v6} {
				must(t, peer.h.AddrAdd(lo, &netlink.Addr{IPNet: hostNet(a), Flags: unix.IFA_F_NODAD}))
			}
		}
	}
	ispAddrs, vpnAddrs := []netip.Addr{ispGw4, ispGw6}, []netip.Addr{vpnGw4, vpnGw6}
	for _, tg := range allTargets {
		ispAddrs = append(ispAddrs, tg.v4, tg.v6)
		vpnAddrs = append(vpnAddrs, tg.v4, tg.v6)
	}
	l.echoServer(l.isp, "isp", ispAddrs)
	l.echoServer(l.vpn, "vpn", vpnAddrs)

	l.warmUp()

	// Strict reverse-path filtering, as on many distributions: replies to
	// direct traffic only pass because routing.Manager loosens the uplink.
	must(t, l.sys.Set("net/ipv4/conf/all/rp_filter", "1"))
	must(t, l.sys.Set("net/ipv4/conf/eth0/rp_filter", "1"))
	return l
}

// warmUp waits until every link answers on both families. Fresh veths
// still run IPv6 link-local DAD / neighbour discovery, and a lost first
// solicitation is retried only after 1 s, longer than a probe waits.
// Probes go to the on-link gateways, which are never rerouted.
func (l *lab) warmUp() {
	for _, gw := range []netip.Addr{ispGw4, ispGw6, vpnGw4, vpnGw6} {
		start := time.Now()
		for attempt := 1; ; attempt++ {
			r := l.send(gw)
			if !r.Blocked {
				l.t.Logf("warm-up: %s answered after %d attempt(s), %v", gw, attempt, time.Since(start).Round(time.Millisecond))
				break
			}
			if time.Since(start) > 10*time.Second {
				l.t.Fatalf("warm-up: %s unreachable: %s", gw, r)
			}
		}
	}
}

func (l *lab) veth(name string, peerNS netns.NsHandle, peer string, a4, a6, p4, p6 netip.Addr, ph *netlink.Handle) netlink.Link {
	t := l.t
	la := netlink.NewLinkAttrs()
	la.Name = name
	must(t, l.hh.LinkAdd(&netlink.Veth{LinkAttrs: la, PeerName: peer, PeerNamespace: netlink.NsFd(peerNS)}))
	link, err := l.hh.LinkByName(name)
	must(t, err)
	plink, err := ph.LinkByName(peer)
	must(t, err)
	must(t, l.hh.AddrAdd(link, &netlink.Addr{IPNet: netOf(a4, 24), Flags: unix.IFA_F_NODAD}))
	must(t, l.hh.AddrAdd(link, &netlink.Addr{IPNet: netOf(a6, 64), Flags: unix.IFA_F_NODAD}))
	must(t, ph.AddrAdd(plink, &netlink.Addr{IPNet: netOf(p4, 24), Flags: unix.IFA_F_NODAD}))
	must(t, ph.AddrAdd(plink, &netlink.Addr{IPNet: netOf(p6, 64), Flags: unix.IFA_F_NODAD}))
	must(t, l.hh.LinkSetUp(link))
	must(t, ph.LinkSetUp(plink))
	return link
}

func (l *lab) route(link netlink.Link, dst string, gw netip.Addr, metric int) {
	_, d, _ := net.ParseCIDR(dst)
	must(l.t, l.hh.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: d, Gw: net.IP(gw.AsSlice()), Priority: metric}))
}

// vpnUp adds Outline-style split default routes (0/1 + 128/1) via the tunnel.
func (l *lab) vpnUp() {
	for _, d := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		l.route(l.tun, d, vpnGw4, 0)
	}
	for _, d := range []string{"::/1", "8000::/1"} {
		l.route(l.tun, d, vpnGw6, 0)
	}
}

func (l *lab) vpnDown() {
	for _, d := range []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"} {
		_, n, _ := net.ParseCIDR(d)
		must(l.t, l.hh.RouteDel(&netlink.Route{LinkIndex: l.tun.Attrs().Index, Dst: n}))
	}
}

// state runs the real collector + analysis inside the host namespace.
func (l *lab) state(params vpnstate.Params) vpnstate.State {
	var s vpnstate.Snapshot
	var err error
	inNS(l.t, l.host, func() { s, err = (&netwatch.Collector{}).Collect(context.Background()) })
	must(l.t, err)
	return vpnstate.Analyze(s, params)
}

// echoServer answers on every given address. One socket per address: a
// wildcard socket would reply from the interface address, and the client's
// connected UDP socket would silently drop such replies.
func (l *lab) echoServer(ns netns.NsHandle, tag string, addrs []netip.Addr) {
	for _, a := range addrs {
		var pc net.PacketConn
		var err error
		inNS(l.t, ns, func() { pc, err = net.ListenPacket("udp", netip.AddrPortFrom(a, 7).String()) })
		must(l.t, err)
		l.t.Cleanup(func() { pc.Close() })
		go func() {
			buf := make([]byte, 512)
			for {
				_, from, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				src := from.(*net.UDPAddr).AddrPort().Addr().Unmap()
				_, _ = pc.WriteTo([]byte(tag+" "+src.String()), from)
			}
		}()
	}
}

// result of one UDP probe from the host namespace.
type result struct {
	Tag     string // "isp" or "vpn"
	Src     string // source address the server saw
	Blocked bool
	Err     string
}

func (r result) String() string {
	if r.Blocked {
		return "blocked " + r.Err
	}
	return "ok " + r.Tag + " " + r.Src
}

func parseResult(s string) result {
	f := strings.Fields(strings.TrimSpace(s))
	if len(f) >= 3 && f[0] == "ok" {
		return result{Tag: f[1], Src: f[2]}
	}
	if len(f) > 0 && f[0] == "blocked" {
		f = f[1:]
	}
	return result{Blocked: true, Err: strings.Join(f, " ")}
}

// probe sends one datagram and waits for the echo. EPERM (dropped in
// postrouting) and timeouts count as blocked.
func probe(target string) result {
	c, err := net.Dial("udp", target)
	if err != nil {
		return result{Blocked: true, Err: err.Error()}
	}
	defer c.Close()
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
		return result{Blocked: true, Err: "bad reply " + string(buf[:n])}
	}
	return result{Tag: f[0], Src: f[1]}
}

// send probes addr from the host namespace (this process).
func (l *lab) send(addr netip.Addr) result {
	var r result
	inNS(l.t, l.host, func() { r = probe(netip.AddrPortFrom(addr, 7).String()) })
	return r
}

// cgroup creates a cgroup v2 directory and returns its path and id.
func newCgroup(t *testing.T, rel string) (string, uint64, int) {
	t.Helper()
	p := filepath.Join("/sys/fs/cgroup", rel)
	must(t, os.MkdirAll(p, 0o755))
	t.Cleanup(func() {
		// innermost first; ignore errors for parents still in use
		for d := p; d != "/sys/fs/cgroup" && d != "/"; d = filepath.Dir(d) {
			_ = os.Remove(d)
		}
	})
	var st unix.Stat_t
	must(t, unix.Stat(p, &st))
	return p, st.Ino, strings.Count(strings.Trim(rel, "/"), "/") + 1
}

// sendFromCgroup probes addr from a child process started directly inside
// the cgroup (clone3 CLONE_INTO_CGROUP) and the host namespace.
func (l *lab) sendFromCgroup(cg string, addr netip.Addr) result {
	t := l.t
	dir, err := os.Open(cg)
	must(t, err)
	defer dir.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"="+netip.AddrPortFrom(addr, 7).String())
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(dir.Fd())}
	var out []byte
	inNS(t, l.host, func() { out, err = cmd.Output() }) // forked from a thread inside the namespace
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			t.Fatalf("helper failed: %v: %s", err, ee.Stderr)
		}
		t.Fatalf("helper: %v", err)
	}
	return parseResult(string(out))
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func hostNet(a netip.Addr) *net.IPNet { return netOf(a, a.BitLen()) }

func netOf(a netip.Addr, bits int) *net.IPNet {
	return &net.IPNet{IP: net.IP(a.AsSlice()), Mask: net.CIDRMask(bits, a.BitLen())}
}
