package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"vpn-protector/internal/api"
	"vpn-protector/internal/config"
	"vpn-protector/internal/dnsproxy"
	"vpn-protector/internal/learn"
	"vpn-protector/internal/netwatch"
	"vpn-protector/internal/resolved"
	"vpn-protector/internal/rules"
	"vpn-protector/internal/vpnstate"
)

// dnsStack owns the DNS proxy, the learner and the resolved integration.
type dnsStack struct {
	log     *slog.Logger
	learner *learn.Learner
	proxy   *dnsproxy.Proxy
	res     *resolved.Manager
	listen  string

	poolKey        string
	normal, direct *dnsproxy.Pool
	stripAAAA      bool
	resolvedOK     bool
	egress         string // last egress, to drop stale upstream connections
}

func poolKey(c *config.Config) string {
	return fmt.Sprintf("%v|%s|%#x", c.DNS.Upstreams, c.DNS.DirectRoute, c.Routing.FwMark)
}

func buildPools(c *config.Config) (normal, direct *dnsproxy.Pool, err error) {
	normal, err = dnsproxy.NewPool(c.DNS.Upstreams, dnsproxy.UpstreamOptions{})
	if err != nil {
		return nil, nil, err
	}
	if c.DNS.DirectRoute == config.DNSRoutePhysical {
		// Same upstreams, but sockets carry the direct mark: lookups of
		// direct domains leave via the physical uplink.
		direct, err = dnsproxy.NewPool(c.DNS.Upstreams, dnsproxy.UpstreamOptions{Mark: c.Routing.FwMark})
		if err != nil {
			normal.Close()
			return nil, nil, err
		}
	}
	return normal, direct, nil
}

// startDNS creates the dummy link, starts the proxy on it and points
// resolved at it. A resolved failure is logged, not fatal: CIDR and app
// rules still work without it, and onState keeps retrying.
func startDNS(ctx context.Context, c *config.Config, sink learn.Sink, nm *netwatch.NMClient, log *slog.Logger) (*dnsStack, error) {
	listen, err := netip.ParseAddrPort(c.DNS.Listen)
	if err != nil {
		return nil, err
	}
	s := &dnsStack{
		log:     log,
		learner: learn.New(sink, time.Duration(c.Routing.IPTTLSeconds)*time.Second, log),
		listen:  c.DNS.Listen,
		res:     resolved.New(listen.Port(), log),
	}
	if err := s.res.RemoveLegacyDropIn(ctx); err != nil {
		log.Warn("removing old resolved drop-in", "err", err)
	}
	linkOK := true
	if err := s.res.CreateLink(); err != nil {
		log.Error("could not create the DNS proxy link; domain rules are inactive", "err", err)
		linkOK = false
	} else if nm != nil {
		if err := nm.SetUnmanaged(ctx, config.DNSLinkName); err != nil {
			log.Debug("marking the DNS link unmanaged in NetworkManager", "err", err)
		}
	}

	if s.normal, s.direct, err = buildPools(c); err != nil {
		s.res.RemoveLink()
		return nil, err
	}
	s.poolKey = poolKey(c)
	s.proxy = dnsproxy.New(log, s.settings(c), func(_ context.Context, l dnsproxy.Learned) error {
		return s.learner.Learn(l.Name, l.Verdict, l.Addrs, l.TTL)
	})
	addrs := []string{c.DNS.Listen}
	if linkOK {
		addrs = append(addrs, s.res.Server().String())
	}
	for _, a := range addrs {
		if err := s.proxy.Start(a); err != nil {
			_ = s.proxy.Shutdown(ctx)
			s.closePools(s.normal, s.direct)
			s.res.RemoveLink()
			return nil, err
		}
	}
	go s.learner.Run(ctx, time.Minute)

	if linkOK {
		if err := s.res.Configure(ctx); err != nil {
			log.Error("could not point systemd-resolved at the DNS proxy; domain rules are inactive", "err", err)
		} else {
			s.resolvedOK = true
		}
	}
	return s, nil
}

func (s *dnsStack) settings(c *config.Config) dnsproxy.Settings {
	return dnsproxy.Settings{
		Matcher:   rules.Compile(c).Domains,
		Normal:    s.normal,
		Direct:    s.direct,
		StripAAAA: s.stripAAAA,
	}
}

// reconfigure applies a new config: matcher, upstreams, reclassification.
func (s *dnsStack) reconfigure(c *config.Config) error {
	if c.DNS.Listen != s.listen {
		s.log.Warn("dns.listen changed; restart the daemon to apply", "old", s.listen, "new", c.DNS.Listen)
	}
	if k := poolKey(c); k != s.poolKey {
		normal, direct, err := buildPools(c)
		if err != nil {
			return err
		}
		oldN, oldD := s.normal, s.direct
		s.normal, s.direct, s.poolKey = normal, direct, k
		// Close old pools once in-flight queries are done with them.
		time.AfterFunc(15*time.Second, func() { s.closePools(oldN, oldD) })
	}
	s.proxy.Update(s.settings(c))
	return s.learner.Reclassify(rules.Compile(c).Domains)
}

// onState follows network changes: AAAA stripping depends on whether the
// uplink has IPv6, and the guard re-removes "~." that NetworkManager or VPN
// clients may have re-added.
func (s *dnsStack) onState(ctx context.Context, c *config.Config, snap vpnstate.Snapshot, st vpnstate.State) {
	strip := c.DNS.FilterAAAAWithoutIPv6 && (!c.Routing.IPv6 || st.Uplink6 == nil)
	if strip != s.stripAAAA {
		s.stripAAAA = strip
		s.proxy.Update(s.settings(c))
		s.log.Info("AAAA answers of direct domains", "stripped", strip)
	}
	// Pooled upstream connections (DoH keeps them open) follow the route
	// they were opened on; after VPN/uplink changes they hang or get reset.
	if eg := egressKey(st); eg != s.egress {
		if s.egress != "" {
			s.closeIdle()
		}
		s.egress = eg
	}
	if s.res.Ifindex() == 0 {
		return // no link: nothing to keep in place
	}
	// Undo foreign changes to our link (and retry a failed Configure).
	if err := s.res.Reassert(ctx); err != nil {
		s.log.Warn("DNS proxy link", "err", err)
	}
	if ok := s.res.Active(ctx); ok != s.resolvedOK {
		s.resolvedOK = ok
		if ok {
			s.log.Info("systemd-resolved uses the DNS proxy again")
		} else {
			s.log.Error("systemd-resolved stopped using the DNS proxy; domain rules are inactive")
		}
	}
	if c.DNS.Guard {
		var idx []int
		for _, l := range snap.Links {
			if l.Name != "lo" {
				idx = append(idx, l.Index)
			}
		}
		slices.Sort(idx)
		if err := s.res.Guard(ctx, idx); err != nil {
			s.log.Warn("DNS guard", "err", err)
		}
	} else if err := s.res.RestoreGuard(ctx); err != nil {
		s.log.Warn("restoring link DNS domains", "err", err)
	}
}

// stop undoes everything in reverse order: link domains restored, the
// proxy link deleted (resolved forgets its settings with it), then the
// proxy stopped.
func (s *dnsStack) stop() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	errs := []error{s.res.RestoreGuard(ctx), s.res.RemoveLink()}
	s.res.Close()
	errs = append(errs, s.proxy.Shutdown(ctx))
	s.closePools(s.normal, s.direct)
	err := errors.Join(errs...)
	if err == nil {
		s.log.Info("DNS restored: link domains restored, proxy link removed, proxy stopped")
	}
	return err
}

func egressKey(st vpnstate.State) string {
	k := fmt.Sprint(st.VPNActive)
	for _, e := range []*vpnstate.Egress{st.Egress4, st.Egress6} {
		if e != nil {
			k += "|" + e.Name
		}
	}
	for _, u := range []*vpnstate.Uplink{st.Uplink4, st.Uplink6} {
		if u != nil {
			k += "|" + u.Name + "@" + u.Gateway.String()
		}
	}
	return k
}

func (s *dnsStack) closeIdle() {
	for _, p := range []*dnsproxy.Pool{s.normal, s.direct} {
		if p != nil {
			p.CloseIdle()
		}
	}
}

func (s *dnsStack) closePools(ps ...*dnsproxy.Pool) {
	for _, p := range ps {
		if p != nil {
			p.Close()
		}
	}
}

func (s *dnsStack) status(c *config.Config) api.DNSStatus {
	st := s.proxy.Stats()
	d, v := s.learner.Counts()
	server, link := "", ""
	if s.res.Ifindex() != 0 {
		server, link = s.res.Server().String(), config.DNSLinkName
	}
	return api.DNSStatus{
		Listen: s.listen, Server: server, Link: link, Resolved: s.resolvedOK, Guard: c.DNS.Guard,
		Upstreams: append([]string{}, c.DNS.Upstreams...),
		Queries:   st.Queries, Failures: st.Failures, LastQuery: st.LastQuery,
		LearnedDirect: d, LearnedVPN: v,
	}
}

// summary is a one-line DNS status for logs.
func (s *dnsStack) summary() string {
	st := s.proxy.Stats()
	d, v := s.learner.Counts()
	return strings.Join([]string{
		fmt.Sprintf("queries=%d", st.Queries), fmt.Sprintf("failures=%d", st.Failures),
		fmt.Sprintf("learned_direct=%d", d), fmt.Sprintf("learned_vpn=%d", v),
	}, " ")
}
