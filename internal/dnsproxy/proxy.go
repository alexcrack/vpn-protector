// Package dnsproxy is the local DNS forwarder systemd-resolved sends every
// query to. Answers for domains with rules have their addresses learned into
// the firewall sets before the reply reaches the application.
package dnsproxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"vpn-protector/internal/rules"
)

// Learned is what the proxy hands to the learner for one answer.
type Learned struct {
	// Name is the domain whose rule produced Verdict (the query name or a
	// CNAME target in the answer).
	Name    string
	Verdict rules.Verdict
	Addrs   []netip.Addr
	TTL     time.Duration // smallest TTL of the address records
}

// Settings can be swapped at runtime (config reload, uplink changes).
type Settings struct {
	Matcher *rules.Matcher
	// Normal resolves everything except direct domains.
	Normal *Pool
	// Direct resolves direct domains; nil means use Normal.
	Direct *Pool
	// StripAAAA drops AAAA records of direct domains (no IPv6 uplink).
	StripAAAA bool
}

type Stats struct {
	Queries   uint64    `json:"queries"`
	Direct    uint64    `json:"direct"`
	VPN       uint64    `json:"vpn"`
	Failures  uint64    `json:"failures"`
	LastQuery time.Time `json:"last_query"`
}

type Proxy struct {
	log   *slog.Logger
	learn func(context.Context, Learned) error

	settings atomic.Pointer[Settings]

	queries, direct, vpn, failures atomic.Uint64
	lastQuery                      atomic.Int64

	mu      sync.Mutex
	servers []*dns.Server
	wg      sync.WaitGroup
}

// New creates a proxy; learn is called synchronously before answering.
func New(log *slog.Logger, s Settings, learn func(context.Context, Learned) error) *Proxy {
	p := &Proxy{log: log, learn: learn}
	p.settings.Store(&s)
	return p
}

// Update swaps settings for subsequent queries. Pools replaced here are not
// closed: the caller closes them after in-flight queries drained.
func (p *Proxy) Update(s Settings) { p.settings.Store(&s) }

func (p *Proxy) Settings() Settings { return *p.settings.Load() }

func (p *Proxy) Stats() Stats {
	s := Stats{Queries: p.queries.Load(), Direct: p.direct.Load(), VPN: p.vpn.Load(), Failures: p.failures.Load()}
	if t := p.lastQuery.Load(); t != 0 {
		s.LastQuery = time.Unix(0, t)
	}
	return s
}

// Start binds UDP and TCP on addr (errors are returned synchronously) and
// serves until Shutdown.
func (p *Proxy) Start(addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return fmt.Errorf("dns proxy: %w", err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		pc.Close()
		return fmt.Errorf("dns proxy: %w", err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, srv := range []*dns.Server{
		{PacketConn: pc, Handler: p, UDPSize: dns.MaxMsgSize},
		{Listener: ln, Handler: p, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second},
	} {
		p.servers = append(p.servers, srv)
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			if err := srv.ActivateAndServe(); err != nil {
				p.log.Error("dns server stopped", "err", err)
			}
		}()
	}
	p.log.Info("DNS proxy listening", "addr", addr)
	return nil
}

func (p *Proxy) Shutdown(ctx context.Context) error {
	p.mu.Lock()
	servers := p.servers
	p.servers = nil
	p.mu.Unlock()
	var errs []error
	for _, s := range servers {
		errs = append(errs, s.ShutdownContext(ctx))
	}
	p.wg.Wait()
	return errors.Join(errs...)
}

// ServeDNS implements dns.Handler.
func (p *Proxy) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	p.queries.Add(1)
	p.lastQuery.Store(time.Now().UnixNano())
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	resp := p.resolve(ctx, req)
	resp.Id = req.Id
	if _, isUDP := w.RemoteAddr().(*net.UDPAddr); isUDP {
		size := dns.MinMsgSize
		if o := req.IsEdns0(); o != nil {
			size = max(int(o.UDPSize()), dns.MinMsgSize)
		}
		resp.Truncate(size)
	}
	if err := w.WriteMsg(resp); err != nil {
		p.log.Debug("writing DNS reply", "err", err)
	}
}

func (p *Proxy) resolve(ctx context.Context, req *dns.Msg) *dns.Msg {
	s := p.settings.Load()
	var qname string
	verdict, matched := rules.None, ""
	if len(req.Question) == 1 {
		qname = req.Question[0].Name
		verdict, _ = s.Matcher.Match(qname)
		if verdict != rules.None {
			matched = qname
		}
	}

	pool := s.Normal
	if verdict == rules.Direct && s.Direct != nil {
		pool = s.Direct
	}
	resp, up, err := pool.Exchange(ctx, req)
	if err != nil {
		p.failures.Add(1)
		p.log.Warn("DNS upstreams failed", "name", qname, "err", err)
		return servfail(req)
	}

	// An unlisted name may be an alias of a listed one (www.example.com
	// CNAME edge.googlevideo.com): the CNAME target's rule applies.
	if verdict == rules.None {
		for _, rr := range resp.Answer {
			if c, ok := rr.(*dns.CNAME); ok {
				if v, _ := s.Matcher.Match(c.Target); v != rules.None {
					verdict, matched = v, c.Target
					if v == rules.VPN {
						break // VPN wins
					}
				}
			}
		}
	}

	if verdict == rules.Direct && s.StripAAAA {
		kept := resp.Answer[:0]
		for _, rr := range resp.Answer {
			if rr.Header().Rrtype != dns.TypeAAAA {
				kept = append(kept, rr)
			}
		}
		resp.Answer = kept
	}

	if verdict != rules.None {
		l := Learned{Name: matched, Verdict: verdict, TTL: -1}
		for _, rr := range resp.Answer {
			var a netip.Addr
			switch r := rr.(type) {
			case *dns.A:
				a, _ = netip.AddrFromSlice(r.A.To4())
			case *dns.AAAA:
				a, _ = netip.AddrFromSlice(r.AAAA.To16())
			default:
				continue
			}
			l.Addrs = append(l.Addrs, a.Unmap())
			if ttl := time.Duration(rr.Header().Ttl) * time.Second; l.TTL < 0 || ttl < l.TTL {
				l.TTL = ttl
			}
		}
		if len(l.Addrs) > 0 {
			if err := p.learn(ctx, l); err != nil {
				p.failures.Add(1)
				p.log.Error("learning addresses failed", "name", qname, "verdict", verdict, "err", err)
				if verdict == rules.VPN {
					// Fail closed: without the guard entry the app could
					// reach these addresses outside the VPN.
					return servfail(req)
				}
			}
		}
		if verdict == rules.Direct {
			p.direct.Add(1)
		} else {
			p.vpn.Add(1)
		}
	}
	p.log.Debug("DNS", "name", qname, "verdict", verdict, "rule_name", matched, "upstream", up.String(), "answers", len(resp.Answer))
	return resp
}

func servfail(req *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetRcode(req, dns.RcodeServerFailure)
	return m
}
