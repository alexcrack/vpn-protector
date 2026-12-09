package dnsproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"vpn-protector/internal/rules"
)

var testLog = slog.New(slog.NewTextHandler(io.Discard, nil))

// fakeDNS answers from a zone; every A answer carries `tag` as last octet
// so tests can tell which upstream answered.
type fakeDNS struct {
	tag   byte
	rcode int
	calls atomic.Int32
	// big: number of A records for "big.example." (forces truncation)
	big int
}

func (f *fakeDNS) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	f.calls.Add(1)
	m := new(dns.Msg)
	m.SetReply(r)
	if f.rcode != 0 {
		m.Rcode = f.rcode
		_ = w.WriteMsg(m)
		return
	}
	q := r.Question[0]
	rr := func(s string) dns.RR { x, err := dns.NewRR(s); must(nil, err); return x }
	switch {
	case q.Name == "www.alias.example.":
		m.Answer = append(m.Answer, rr("www.alias.example. 300 IN CNAME edge.googlevideo.com."))
		if q.Qtype == dns.TypeA {
			m.Answer = append(m.Answer, rr(fmt.Sprintf("edge.googlevideo.com. 120 IN A 198.51.100.%d", f.tag)))
		}
	case q.Name == "big.example." && q.Qtype == dns.TypeA:
		for i := range f.big {
			m.Answer = append(m.Answer, rr(fmt.Sprintf("big.example. 60 IN A 10.0.%d.%d", i/250, i%250)))
		}
	case q.Qtype == dns.TypeA:
		m.Answer = append(m.Answer, rr(fmt.Sprintf("%s 600 IN A 192.0.2.%d", q.Name, f.tag)))
		m.Answer = append(m.Answer, rr(fmt.Sprintf("%s 60 IN A 203.0.113.%d", q.Name, f.tag)))
	case q.Qtype == dns.TypeAAAA:
		m.Answer = append(m.Answer, rr(fmt.Sprintf("%s 300 IN AAAA 2001:db8::%d", q.Name, f.tag)))
	}
	_ = w.WriteMsg(m)
}

// startPlain serves h on UDP and TCP of the same 127.0.0.1 port.
func startPlain(t *testing.T, h dns.Handler) string {
	t.Helper()
	for range 20 {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		must(t, err)
		ln, err := net.Listen("tcp", pc.LocalAddr().String())
		if err != nil {
			pc.Close()
			continue
		}
		for _, s := range []*dns.Server{{PacketConn: pc, Handler: h}, {Listener: ln, Handler: h}} {
			go func() { _ = s.ActivateAndServe() }()
			t.Cleanup(func() { _ = s.Shutdown() })
		}
		return pc.LocalAddr().String()
	}
	t.Fatal("no free port")
	return ""
}

// testTLS returns a certificate for 127.0.0.1 and a pool trusting it.
func testTLS(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv.TLS.Certificates[0], pool
}

func startDoT(t *testing.T, h dns.Handler, cert tls.Certificate) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	must(t, err)
	s := &dns.Server{Listener: ln, Net: "tcp-tls", Handler: h}
	go func() { _ = s.ActivateAndServe() }()
	t.Cleanup(func() { _ = s.Shutdown() })
	return ln.Addr().String()
}

// dohHandler adapts a dns.Handler to RFC 8484 POST.
type dohWriter struct {
	dns.ResponseWriter
	msg *dns.Msg
}

func (w *dohWriter) WriteMsg(m *dns.Msg) error { w.msg = m; return nil }
func (w *dohWriter) RemoteAddr() net.Addr      { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

func startDoH(t *testing.T, h dns.Handler) (string, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" || r.URL.Path != "/dns-query" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		body, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if err := q.Unpack(body); err != nil || q.Id != 0 {
			http.Error(w, "bad message", http.StatusBadRequest)
			return
		}
		dw := &dohWriter{}
		h.ServeDNS(dw, q)
		out, _ := dw.msg.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv.URL + "/dns-query", pool
}

type learnLog struct {
	mu   sync.Mutex
	got  []Learned
	fail error
}

func (l *learnLog) learn(_ context.Context, x Learned) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail != nil {
		return l.fail
	}
	l.got = append(l.got, x)
	return nil
}

func (l *learnLog) last() Learned {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.got) == 0 {
		return Learned{}
	}
	return l.got[len(l.got)-1]
}

func pool(t *testing.T, o UpstreamOptions, specs ...string) *Pool {
	t.Helper()
	p, err := NewPool(specs, o)
	must(t, err)
	t.Cleanup(p.Close)
	return p
}

// startProxy runs a proxy on a free port and returns its address.
func startProxy(t *testing.T, s Settings, ll *learnLog) (*Proxy, string) {
	t.Helper()
	p := New(testLog, s, ll.learn)
	for range 20 {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		must(t, err)
		addr := pc.LocalAddr().String()
		pc.Close()
		if err := p.Start(addr); err == nil {
			t.Cleanup(func() { _ = p.Shutdown(context.Background()) })
			return p, addr
		}
	}
	t.Fatal("cannot start proxy")
	return nil, ""
}

func query(t *testing.T, addr, name string, qtype uint16, network string) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	c := &dns.Client{Net: network, Timeout: 5 * time.Second}
	r, _, err := c.Exchange(m, addr)
	must(t, err)
	return r
}

func aRecords(m *dns.Msg) []string {
	var out []string
	for _, rr := range m.Answer {
		switch r := rr.(type) {
		case *dns.A:
			out = append(out, r.A.String())
		case *dns.AAAA:
			out = append(out, r.AAAA.String())
		}
	}
	return out
}

func TestForwardAndLearn(t *testing.T) {
	normal := startPlain(t, &fakeDNS{tag: 1})
	direct := startPlain(t, &fakeDNS{tag: 2})
	ll := &learnLog{}
	m := rules.NewMatcher([]string{"youtube.com", "googlevideo.com"}, []string{"vk.ru"})
	p, addr := startProxy(t, Settings{Matcher: m, Normal: pool(t, UpstreamOptions{}, "udp://"+normal), Direct: pool(t, UpstreamOptions{}, "udp://"+direct)}, ll)

	// Unlisted: normal upstream, nothing learned.
	r := query(t, addr, "example.com.", dns.TypeA, "udp")
	if got := aRecords(r); len(got) != 2 || got[0] != "192.0.2.1" || len(ll.got) != 0 {
		t.Fatalf("unlisted: %v learned=%v", got, ll.got)
	}

	// Direct domain: resolved via the direct pool, learned with min TTL.
	r = query(t, addr, "www.youtube.com.", dns.TypeA, "udp")
	l := ll.last()
	if got := aRecords(r); len(got) != 2 || got[0] != "192.0.2.2" {
		t.Fatalf("direct answer: %v", got)
	}
	if l.Verdict != rules.Direct || l.Name != "www.youtube.com." || len(l.Addrs) != 2 || l.TTL != 60*time.Second {
		t.Fatalf("learned %+v", l)
	}

	// VPN domain over TCP: normal pool.
	r = query(t, addr, "api.vk.ru.", dns.TypeAAAA, "tcp")
	if l = ll.last(); l.Verdict != rules.VPN || l.Addrs[0] != netip.MustParseAddr("2001:db8::1") || aRecords(r)[0] != "2001:db8::1" {
		t.Fatalf("vpn: %+v %v", l, aRecords(r))
	}

	// Unlisted alias of a listed CNAME target: the target's rule applies.
	r = query(t, addr, "www.alias.example.", dns.TypeA, "udp")
	if l = ll.last(); l.Verdict != rules.Direct || l.Name != "edge.googlevideo.com." || l.Addrs[0] != netip.MustParseAddr("198.51.100.1") {
		t.Fatalf("cname: %+v", l)
	}
	if st := p.Stats(); st.Queries != 4 || st.Direct != 2 || st.VPN != 1 || st.LastQuery.IsZero() {
		t.Fatalf("stats %+v", st)
	}
}

func TestStripAAAA(t *testing.T) {
	up := startPlain(t, &fakeDNS{tag: 1})
	ll := &learnLog{}
	m := rules.NewMatcher([]string{"youtube.com"}, nil)
	_, addr := startProxy(t, Settings{Matcher: m, Normal: pool(t, UpstreamOptions{}, "udp://"+up), StripAAAA: true}, ll)

	if r := query(t, addr, "youtube.com.", dns.TypeAAAA, "udp"); len(r.Answer) != 0 || r.Rcode != dns.RcodeSuccess {
		t.Fatalf("AAAA of direct domain must be empty NOERROR: %v", r)
	}
	if len(ll.got) != 0 {
		t.Fatal("stripped addresses must not be learned")
	}
	if r := query(t, addr, "other.org.", dns.TypeAAAA, "udp"); len(r.Answer) != 1 {
		t.Fatal("AAAA of unlisted domains must stay")
	}
}

func TestFailover(t *testing.T) {
	bad := &fakeDNS{rcode: dns.RcodeServerFailure}
	good := &fakeDNS{tag: 7}
	ll := &learnLog{}
	pl := pool(t, UpstreamOptions{Timeout: 300 * time.Millisecond}, "udp://"+startPlain(t, bad), "udp://127.0.0.1:1", "udp://"+startPlain(t, good))
	_, addr := startProxy(t, Settings{Matcher: rules.NewMatcher(nil, nil), Normal: pl}, ll)

	if r := query(t, addr, "a.example.", dns.TypeA, "udp"); r.Rcode != dns.RcodeSuccess || aRecords(r)[0] != "192.0.2.7" {
		t.Fatalf("failover: %v", r)
	}
	// The working upstream is tried first from now on.
	before := bad.calls.Load()
	query(t, addr, "b.example.", dns.TypeA, "udp")
	if bad.calls.Load() != before {
		t.Fatal("failed upstream retried before the working one")
	}

	dead := pool(t, UpstreamOptions{Timeout: 200 * time.Millisecond}, "udp://127.0.0.1:1")
	_, addr2 := startProxy(t, Settings{Matcher: rules.NewMatcher(nil, nil), Normal: dead}, ll)
	if r := query(t, addr2, "a.example.", dns.TypeA, "udp"); r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("all upstreams down must be SERVFAIL: %v", r)
	}
}

func TestLearnFailure(t *testing.T) {
	up := startPlain(t, &fakeDNS{tag: 1})
	ll := &learnLog{fail: errors.New("nftables: EPERM")}
	m := rules.NewMatcher([]string{"youtube.com"}, []string{"vk.ru"})
	_, addr := startProxy(t, Settings{Matcher: m, Normal: pool(t, UpstreamOptions{}, "udp://"+up)}, ll)

	if r := query(t, addr, "vk.ru.", dns.TypeA, "udp"); r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("VPN domain must fail closed: %v", r)
	}
	if r := query(t, addr, "youtube.com.", dns.TypeA, "udp"); r.Rcode != dns.RcodeSuccess || len(r.Answer) != 2 {
		t.Fatalf("direct domain must still resolve (falls back to VPN routing): %v", r)
	}
}

func TestTruncation(t *testing.T) {
	up := startPlain(t, &fakeDNS{big: 120}) // ~1900 bytes: upstream UDP is truncated too
	_, addr := startProxy(t, Settings{Matcher: rules.NewMatcher(nil, nil), Normal: pool(t, UpstreamOptions{}, "udp://"+up)}, &learnLog{})

	r := query(t, addr, "big.example.", dns.TypeA, "udp")
	if !r.Truncated || len(r.Answer) >= 120 {
		t.Fatalf("UDP answer without EDNS must be truncated: tc=%v n=%d", r.Truncated, len(r.Answer))
	}
	if r := query(t, addr, "big.example.", dns.TypeA, "tcp"); r.Truncated || len(r.Answer) != 120 {
		t.Fatalf("TCP answer must be complete (proxy retried upstream over TCP): tc=%v n=%d", r.Truncated, len(r.Answer))
	}
}

func TestEncryptedUpstreams(t *testing.T) {
	cert, roots := testTLS(t)
	dot := startDoT(t, &fakeDNS{tag: 3}, cert)
	dohURL, dohRoots := startDoH(t, &fakeDNS{tag: 4})

	for _, c := range []struct {
		spec  string
		roots *x509.CertPool
		tag   string
	}{
		{"tls://" + dot, roots, "192.0.2.3"},
		{dohURL, dohRoots, "192.0.2.4"},
	} {
		ll := &learnLog{}
		m := rules.NewMatcher([]string{"ru"}, nil)
		_, addr := startProxy(t, Settings{Matcher: m, Normal: pool(t, UpstreamOptions{RootCAs: c.roots}, c.spec)}, ll)
		r := query(t, addr, "ya.ru.", dns.TypeA, "udp")
		if got := aRecords(r); len(got) == 0 || got[0] != c.tag || ll.last().Verdict != rules.Direct {
			t.Fatalf("%s: %v learned=%+v", c.spec, r, ll.last())
		}
		// Untrusted certificate: must fail, not silently downgrade.
		_, addr2 := startProxy(t, Settings{Matcher: m, Normal: pool(t, UpstreamOptions{Timeout: time.Second}, c.spec)}, &learnLog{})
		if r := query(t, addr2, "ya.ru.", dns.TypeA, "udp"); r.Rcode != dns.RcodeServerFailure {
			t.Fatalf("%s with untrusted certificate: %v", c.spec, r)
		}
	}
}

func must(t *testing.T, err error) {
	if err != nil {
		if t == nil {
			panic(err)
		}
		t.Helper()
		t.Fatal(err)
	}
}

func TestDoHRetriesBrokenConnection(t *testing.T) {
	var n atomic.Int32
	inner := &fakeDNS{tag: 5}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 1 {
			panic(http.ErrAbortHandler) // connection/stream dies mid-request
		}
		body, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		_ = q.Unpack(body)
		dw := &dohWriter{}
		inner.ServeDNS(dw, q)
		out, _ := dw.msg.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())

	u, err := NewUpstream(srv.URL+"/dns-query", UpstreamOptions{RootCAs: roots})
	must(t, err)
	defer u.Close()
	m := new(dns.Msg)
	m.SetQuestion("a.example.", dns.TypeA)
	r, err := u.Exchange(context.Background(), m)
	if err != nil || len(r.Answer) != 2 || n.Load() != 2 {
		t.Fatalf("retry: %v %v requests=%d", r, err, n.Load())
	}
}
