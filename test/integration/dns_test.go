//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"vpn-protector/internal/config"
	"vpn-protector/internal/dnsproxy"
	"vpn-protector/internal/firewall"
	"vpn-protector/internal/learn"
	"vpn-protector/internal/netwatch"
	"vpn-protector/internal/routing"
	"vpn-protector/internal/rules"
	"vpn-protector/internal/vpnstate"
)

const dnsHelperEnv = "VPNPROT_DNS_HELPER" // value: dns.direct_route

var labDNS = netip.MustParseAddr("198.51.100.53")

// zones: answers of the DNS server behind each path.
var zones = map[string]map[string]string{
	"isp": {"www.youtube.com.": "198.51.100.11", "vk.ru.": "192.0.2.99", "example.org.": "192.0.2.98"},
	// Each name gets its own address: addresses shared by a direct and an
	// unlisted name follow the direct one (inherent to DNS-based routing).
	"vpn": {"www.youtube.com.": "203.0.113.5", "vk.ru.": "198.51.100.13", "example.org.": "198.51.100.10"},
}

func (l *lab) dnsServer(ns netns.NsHandle, h *netlink.Handle, tag string) {
	lo, _ := h.LinkByName("lo")
	must(l.t, h.AddrAdd(lo, &netlink.Addr{IPNet: hostNet(labDNS), Flags: unix.IFA_F_NODAD}))
	var pc net.PacketConn
	var err error
	inNS(l.t, ns, func() { pc, err = net.ListenPacket("udp", netip.AddrPortFrom(labDNS, 53).String()) })
	must(l.t, err)
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if ip, ok := zones[tag][r.Question[0].Name]; ok && r.Question[0].Qtype == dns.TypeA {
			rr, _ := dns.NewRR(fmt.Sprintf("%s 60 IN A %s", r.Question[0].Name, ip))
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	l.t.Cleanup(func() { _ = srv.Shutdown() })
}

type dnsStep struct {
	Step   string `json:"step"`
	Name   string `json:"name"`
	Answer string `json:"answer"`
	Probe  string `json:"probe"`
	Err    string `json:"err,omitempty"`
}

func TestDNSEndToEnd(t *testing.T) {
	requireRoot(t)
	for _, route := range []config.DNSRoute{config.DNSRoutePhysical, config.DNSRouteVPN} {
		t.Run(string(route), func(t *testing.T) {
			l := newLab(t)
			l.dnsServer(l.isp, l.ih, "isp")
			l.dnsServer(l.vpn, l.vh, "vpn")
			l.vpnUp()

			cmd := exec.Command(os.Args[0], "-test.run=^$")
			cmd.Env = append(os.Environ(), dnsHelperEnv+"="+string(route))
			var out []byte
			var err error
			inNS(t, l.host, func() { out, err = cmd.CombinedOutput() })
			if err != nil {
				t.Fatalf("helper: %v\n%s", err, out)
			}
			steps := map[string]dnsStep{}
			for _, line := range strings.Split(string(out), "\n") {
				var s dnsStep
				if json.Unmarshal([]byte(line), &s) == nil && s.Step != "" {
					steps[s.Step] = s
					t.Logf("%-22s %-16s answer=%-14s probe=%s %s", s.Step, s.Name, s.Answer, s.Probe, s.Err)
				}
			}
			want := func(step, answer, probePrefix string) {
				t.Helper()
				s, ok := steps[step]
				if !ok {
					t.Fatalf("step %s missing; helper output:\n%s", step, out)
				}
				if s.Answer != answer || !strings.HasPrefix(s.Probe, probePrefix) {
					t.Errorf("%s: answer=%s probe=%q; want answer=%s probe %s…", step, s.Answer, s.Probe, answer, probePrefix)
				}
			}
			direct := "198.51.100.11" // resolved by the ISP's DNS via the marked socket
			if route == config.DNSRouteVPN {
				direct = "203.0.113.5"
			}
			want("direct domain", direct, "ok isp 192.168.50.2")
			want("vpn domain", "198.51.100.13", "ok vpn")
			want("unlisted domain", "198.51.100.10", "ok vpn")
			want("vpn domain, VPN down", "198.51.100.13", "blocked")
			want("direct, VPN down", direct, "ok isp")
		})
	}
}

// dnsHelper runs in a child process inside the lab's host namespace: the
// whole stack (firewall, routing, proxy, learner) as the daemon wires it.
func dnsHelper(route string) int {
	emit := func(s dnsStep) { b, _ := json.Marshal(s); fmt.Println(string(b)) }
	fail := func(err error) int { fmt.Println("helper error:", err); return 1 }

	cfg := config.Default()
	cfg.DNS.Upstreams = []string{"udp://" + netip.AddrPortFrom(labDNS, 53).String()}
	cfg.DNS.DirectRoute = config.DNSRoute(route)
	cfg.Rules = []config.Rule{
		{Type: config.RuleDomain, Value: "youtube.com", Action: config.ActionDirect, Enabled: true},
		{Type: config.RuleDomain, Value: "vk.ru", Action: config.ActionVPN, Enabled: true},
	}
	if err := cfg.Normalize(); err != nil {
		return fail(err)
	}

	fw, err := firewall.New()
	if err != nil {
		return fail(err)
	}
	defer fw.Close()
	rt := routing.New(nil, routing.ProcSysctl{}, routing.Options{Mark: cfg.Routing.FwMark, Table: cfg.Routing.Table, Priority: cfg.Routing.RulePriority, IPv6: true, RPFilter: true}, testLog)
	defer rt.Close()
	sync := func() error {
		s, err := (&netwatch.Collector{}).Collect(context.Background())
		if err != nil {
			return err
		}
		st := vpnstate.Analyze(s, vpnstate.ParamsFrom(cfg))
		return rt.Apply(st.Uplink4, st.Uplink6)
	}
	if err := sync(); err != nil {
		return fail(err)
	}
	if err := fw.Apply(firewall.SpecFrom(cfg, rules.Compile(cfg))); err != nil {
		return fail(err)
	}

	normal, err := dnsproxy.NewPool(cfg.DNS.Upstreams, dnsproxy.UpstreamOptions{Timeout: time.Second})
	if err != nil {
		return fail(err)
	}
	settings := dnsproxy.Settings{Matcher: rules.Compile(cfg).Domains, Normal: normal}
	if cfg.DNS.DirectRoute == config.DNSRoutePhysical {
		if settings.Direct, err = dnsproxy.NewPool(cfg.DNS.Upstreams, dnsproxy.UpstreamOptions{Mark: cfg.Routing.FwMark, Timeout: time.Second}); err != nil {
			return fail(err)
		}
	}
	lr := learn.New(fw, time.Hour, testLog)
	proxy := dnsproxy.New(testLog, settings, func(_ context.Context, x dnsproxy.Learned) error {
		return lr.Learn(x.Name, x.Verdict, x.Addrs, x.TTL)
	})
	if err := proxy.Start("127.0.0.1:5300"); err != nil {
		return fail(err)
	}
	defer proxy.Shutdown(context.Background())

	ask := func(step, name string) netip.Addr {
		m := new(dns.Msg)
		m.SetQuestion(name, dns.TypeA)
		r, _, err := (&dns.Client{Timeout: 3 * time.Second}).Exchange(m, "127.0.0.1:5300")
		s := dnsStep{Step: step, Name: name}
		var a netip.Addr
		if err != nil {
			s.Err = err.Error()
		} else if len(r.Answer) > 0 {
			a, _ = netip.AddrFromSlice(r.Answer[0].(*dns.A).A.To4())
			s.Answer = a.String()
			// The address must be usable immediately: probe right away.
			s.Probe = probe(netip.AddrPortFrom(a, 7).String()).String()
		} else {
			s.Err = "empty answer: " + dns.RcodeToString[r.Rcode]
		}
		emit(s)
		return a
	}
	directIP := ask("direct domain", "www.youtube.com.")
	vpnIP := ask("vpn domain", "vk.ru.")
	ask("unlisted domain", "example.org.")

	// VPN goes down (routes removed by the "VPN client").
	tun, err := netlink.LinkByName("wgtest0")
	if err != nil {
		return fail(err)
	}
	for _, d := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		_, n, _ := net.ParseCIDR(d)
		_ = netlink.RouteDel(&netlink.Route{LinkIndex: tun.Attrs().Index, Dst: n})
	}
	if err := sync(); err != nil {
		return fail(err)
	}
	emit(dnsStep{Step: "vpn domain, VPN down", Name: "vk.ru.", Answer: vpnIP.String(), Probe: probe(netip.AddrPortFrom(vpnIP, 7).String()).String()})
	emit(dnsStep{Step: "direct, VPN down", Name: "www.youtube.com.", Answer: directIP.String(), Probe: probe(netip.AddrPortFrom(directIP, 7).String()).String()})
	return 0
}

func init() {
	if route := os.Getenv(dnsHelperEnv); route != "" {
		os.Exit(dnsHelper(route))
	}
}
