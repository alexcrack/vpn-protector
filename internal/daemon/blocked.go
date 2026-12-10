package daemon

import (
	"context"
	"net/netip"
	"strings"

	"vpn-protector/internal/blocked"
	"vpn-protector/internal/config"
	"vpn-protector/internal/firewall"
	"vpn-protector/internal/rules"
)

// blockedStack reports what the kill switch drops (Blocked signal).
type blockedStack struct {
	nf     *blocked.NFLog
	mon    *blocked.Monitor
	cancel context.CancelFunc
	done   chan struct{}
}

// startBlocked listens to the firewall's NFLOG group. Failing is not fatal:
// only the block reports are lost.
func (d *Daemon) startBlocked(ctx context.Context) (*blockedStack, error) {
	nf, err := blocked.ListenNFLog(firewall.NFLogGroup)
	if err != nil {
		return nil, err
	}
	paths := &blocked.CgroupPaths{Root: "/sys/fs/cgroup"}
	b := &blockedStack{nf: nf, done: make(chan struct{})}
	b.mon = &blocked.Monitor{
		Resolve: func(f blocked.Flow) blocked.Report { return d.resolveBlocked(paths, f) },
		Emit: func(r blocked.Report) {
			d.mu.Lock()
			srv := d.srv
			d.mu.Unlock()
			if srv != nil {
				srv.EmitBlocked(r)
			}
		},
		Log: d.log,
	}
	ctx, b.cancel = context.WithCancel(ctx)
	stopTick := make(chan struct{})
	go b.mon.Tick(stopTick)
	go func() {
		defer close(b.done)
		defer close(stopTick)
		lost := func() { d.log.Debug("block reports lost: NFLOG receive buffer full") }
		if err := nf.Run(ctx, b.mon.Packet, lost); err != nil {
			d.log.Error("block reports stopped", "err", err)
		}
	}()
	return b, nil
}

func (b *blockedStack) stop() error {
	b.cancel()
	<-b.done
	return b.nf.Close()
}

// resolveBlocked attributes a dropped packet: to the app whose rule made
// it VPN-only (found through the sending socket's cgroup), otherwise to
// its VPN-only destination, named by the DNS name it was learned from.
func (d *Daemon) resolveBlocked(paths *blocked.CgroupPaths, f blocked.Flow) blocked.Report {
	d.mu.Lock()
	apps, dns, cfg, geo := d.apps, d.dns, d.cfg, d.geo
	d.mu.Unlock()

	if apps != nil {
		if cg, _, err := blocked.SocketCgroup(f); err == nil {
			if p, err := paths.Path(cg); err == nil {
				if ref, ok := apps.w.Describe(p); ok && ref.Verdict == rules.VPN {
					r := blocked.Report{Kind: blocked.KindApp, Name: ref.Name, AppID: ref.AppID, Rules: []blocked.RuleRef{}}
					for _, v := range ref.Rules {
						r.Rules = append(r.Rules, blocked.RuleRef{Type: string(config.RuleApp), Value: v})
					}
					return r
				}
			} else {
				d.log.Debug("block report: cgroup path", "err", err)
			}
		}
	}

	dst := f.Dst.Unmap()
	r := blocked.Report{Kind: blocked.KindDestination, Name: dst.String(), Addr: dst.String(), Rules: []blocked.RuleRef{}}
	if dns != nil {
		if n := dns.learner.NameFor(dst, rules.VPN); n != "" {
			r.Name = n
			if v, rule := rules.Compile(cfg).Domains.Match(n); v == rules.VPN && rule != "" {
				r.Rules = append(r.Rules, blocked.RuleRef{Type: string(config.RuleDomain), Value: rule})
			}
		}
	}
	if len(r.Rules) == 0 {
		r.Rules = vpnNetworkRules(cfg, dst, func(cc string) []netip.Prefix {
			if geo == nil {
				return nil
			}
			v4, v6, _ := geo.Lookup(cc)
			return append(v4, v6...)
		})
	}
	return r
}

// vpnNetworkRules returns the enabled VPN-only CIDR and country rules that
// contain a.
func vpnNetworkRules(cfg *config.Config, a netip.Addr, country func(string) []netip.Prefix) []blocked.RuleRef {
	out := []blocked.RuleRef{}
	for _, r := range cfg.Rules {
		if !r.Enabled || r.Action != config.ActionVPN {
			continue
		}
		var nets []netip.Prefix
		switch r.Type {
		case config.RuleCIDR:
			if p, err := netip.ParsePrefix(r.Value); err == nil {
				nets = []netip.Prefix{p}
			} else if ad, err := netip.ParseAddr(r.Value); err == nil {
				nets = []netip.Prefix{netip.PrefixFrom(ad, ad.BitLen())}
			}
		case config.RuleCountry:
			nets = country(strings.ToUpper(r.Value))
		}
		for _, p := range nets {
			if p.Contains(a) {
				out = append(out, blocked.RuleRef{Type: string(r.Type), Value: r.Value})
				break
			}
		}
	}
	return out
}
