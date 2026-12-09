package dnsproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
)

// Upstream resolves one DNS message.
type Upstream interface {
	Exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, error)
	String() string
	// CloseIdle drops pooled connections (after a route change).
	CloseIdle()
	Close()
}

// UpstreamOptions apply to every upstream of a pool.
type UpstreamOptions struct {
	// Mark is set as SO_MARK on upstream sockets (0 = none). With the direct
	// fwmark, queries leave via the physical uplink.
	Mark uint32
	// RootCAs overrides the system roots (tests).
	RootCAs *x509.CertPool
	// Timeout per attempt.
	Timeout time.Duration
}

func (o UpstreamOptions) dialer() *net.Dialer {
	d := &net.Dialer{Timeout: o.Timeout}
	if o.Mark != 0 {
		mark := int(o.Mark)
		d.Control = func(_, _ string, c syscall.RawConn) error {
			var serr error
			if err := c.Control(func(fd uintptr) {
				serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
			}); err != nil {
				return err
			}
			if serr != nil {
				return fmt.Errorf("SO_MARK: %w", serr)
			}
			return nil
		}
	}
	return d
}

// NewUpstream builds an upstream from a normalized spec
// (udp://ip:port, tls://ip:port, https://ip[:port]/path).
func NewUpstream(spec string, o UpstreamOptions) (Upstream, error) {
	if o.Timeout == 0 {
		o.Timeout = 3 * time.Second
	}
	u, err := url.Parse(spec)
	if err != nil {
		return nil, err
	}
	tlsConf := &tls.Config{ServerName: u.Hostname(), RootCAs: o.RootCAs, MinVersion: tls.VersionTLS12}
	switch u.Scheme {
	case "udp":
		return &plainUpstream{
			addr: u.Host,
			udp:  &dns.Client{Net: "udp", Dialer: o.dialer(), Timeout: o.Timeout, UDPSize: dns.DefaultMsgSize},
			tcp:  &dns.Client{Net: "tcp", Dialer: o.dialer(), Timeout: o.Timeout},
		}, nil
	case "tls":
		return &plainUpstream{
			addr: u.Host, tls: true,
			tcp: &dns.Client{Net: "tcp-tls", Dialer: o.dialer(), Timeout: o.Timeout, TLSConfig: tlsConf},
		}, nil
	case "https":
		tr := &http.Transport{
			DialContext:         o.dialer().DialContext,
			TLSClientConfig:     tlsConf,
			ForceAttemptHTTP2:   true,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     90 * time.Second,
			TLSHandshakeTimeout: o.Timeout,
		}
		return &dohUpstream{url: u.String(), tr: tr, client: &http.Client{Transport: tr, Timeout: o.Timeout}}, nil
	}
	return nil, fmt.Errorf("unsupported upstream %q", spec)
}

// plainUpstream speaks DNS over UDP (with TCP fallback on truncation) or
// DNS over TLS (a new connection per query).
type plainUpstream struct {
	addr     string
	tls      bool
	udp, tcp *dns.Client
}

func (p *plainUpstream) String() string {
	if p.tls {
		return "tls://" + p.addr
	}
	return "udp://" + p.addr
}

func (p *plainUpstream) Close()     {}
func (p *plainUpstream) CloseIdle() {}

func (p *plainUpstream) Exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	if p.tls {
		r, _, err := p.tcp.ExchangeContext(ctx, m, p.addr)
		return r, err
	}
	r, _, err := p.udp.ExchangeContext(ctx, m, p.addr)
	if err == nil && r.Truncated {
		r, _, err = p.tcp.ExchangeContext(ctx, m, p.addr)
	}
	return r, err
}

// dohUpstream implements RFC 8484 (POST, application/dns-message) over a
// pooled HTTP/2 connection.
type dohUpstream struct {
	url    string
	tr     *http.Transport
	client *http.Client
}

func (d *dohUpstream) String() string { return d.url }
func (d *dohUpstream) Close()         { d.tr.CloseIdleConnections() }
func (d *dohUpstream) CloseIdle()     { d.tr.CloseIdleConnections() }

// Exchange retries once on a fresh connection when the pooled one fails
// (reset after a route change, server-side idle close).
func (d *dohUpstream) Exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	r, err := d.exchange(ctx, m)
	var he *httpStatusError
	if err != nil && ctx.Err() == nil && !errors.As(err, &he) {
		d.tr.CloseIdleConnections()
		r, err = d.exchange(ctx, m)
	}
	return r, err
}

type httpStatusError struct {
	url  string
	code int
}

func (e *httpStatusError) Error() string { return fmt.Sprintf("DoH %s: HTTP %d", e.url, e.code) }

func (d *dohUpstream) exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	q := m.Copy()
	q.Id = 0 // RFC 8484 §4.1: improves HTTP cacheability
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.url, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &httpStatusError{d.url, resp.StatusCode}
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/dns-message") {
		return nil, fmt.Errorf("DoH %s: unexpected content type %q", d.url, ct)
	}
	r := new(dns.Msg)
	if err := r.Unpack(body); err != nil {
		return nil, fmt.Errorf("DoH %s: %w", d.url, err)
	}
	r.Id = m.Id
	return r, nil
}

// Pool tries upstreams in order, starting with the last one that worked.
type Pool struct {
	ups []Upstream
	mu  sync.Mutex
	cur int
}

func NewPool(specs []string, o UpstreamOptions) (*Pool, error) {
	p := &Pool{}
	for _, s := range specs {
		u, err := NewUpstream(s, o)
		if err != nil {
			p.Close()
			return nil, err
		}
		p.ups = append(p.ups, u)
	}
	if len(p.ups) == 0 {
		return nil, errors.New("no upstreams")
	}
	return p, nil
}

func (p *Pool) CloseIdle() {
	for _, u := range p.ups {
		u.CloseIdle()
	}
}

func (p *Pool) Close() {
	for _, u := range p.ups {
		u.Close()
	}
}

// Exchange returns the first successful answer. SERVFAIL/REFUSED answers
// count as failures so the next upstream gets a chance.
func (p *Pool) Exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, Upstream, error) {
	p.mu.Lock()
	start := p.cur
	p.mu.Unlock()
	var errs []error
	for i := range p.ups {
		idx := (start + i) % len(p.ups)
		u := p.ups[idx]
		r, err := u.Exchange(ctx, m)
		if err == nil && (r.Rcode == dns.RcodeServerFailure || r.Rcode == dns.RcodeRefused) {
			err = fmt.Errorf("%s: %s", u, dns.RcodeToString[r.Rcode])
		}
		if err == nil {
			p.mu.Lock()
			p.cur = idx
			p.mu.Unlock()
			return r, u, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", u, err))
		if ctx.Err() != nil {
			break
		}
	}
	return nil, nil, errors.Join(errs...)
}
