// Package learn keeps the DNS-learned destination addresses: which names
// produced them, which verdict they carry and when they expire. It mirrors
// that state into the firewall's dynamic sets.
package learn

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"vpn-protector/internal/rules"
)

// Sink is the firewall side (firewall.Firewall implements it).
type Sink interface {
	AddAddrs(v rules.Verdict, addrs []netip.Addr) error
	DelAddrs(v rules.Verdict, addrs []netip.Addr) error
}

// maxNames bounds the remembered names per address (CDN addresses can
// serve thousands of names).
const maxNames = 16

type entry struct {
	verdict rules.Verdict
	names   map[string]rules.Verdict
	expires time.Time
}

type Learner struct {
	sink Sink
	ttl  time.Duration
	log  *slog.Logger
	now  func() time.Time

	mu      sync.Mutex
	entries map[netip.Addr]*entry
}

// New creates a learner. ttl is the minimum lifetime of an address after its
// last lookup (routing.ip_ttl_seconds).
func New(sink Sink, ttl time.Duration, log *slog.Logger) *Learner {
	return &Learner{sink: sink, ttl: ttl, log: log, now: time.Now, entries: map[netip.Addr]*entry{}}
}

// combine: one address used by a VPN-only and a direct name must stay in
// the VPN (failing safe).
func combine(a, b rules.Verdict) rules.Verdict {
	if a == rules.VPN || b == rules.VPN {
		return rules.VPN
	}
	if a == rules.Direct || b == rules.Direct {
		return rules.Direct
	}
	return rules.None
}

type delta struct {
	add, del map[rules.Verdict][]netip.Addr
}

func newDelta() delta {
	return delta{add: map[rules.Verdict][]netip.Addr{}, del: map[rules.Verdict][]netip.Addr{}}
}

// apply pushes removals first (an address switching from direct to VPN is
// briefly in neither set, i.e. plain routing, never in both), then additions.
func (l *Learner) apply(d delta) error {
	var errs []error
	for v, as := range d.del {
		if len(as) > 0 {
			errs = append(errs, l.sink.DelAddrs(v, as))
		}
	}
	for v, as := range d.add {
		if len(as) > 0 {
			errs = append(errs, l.sink.AddAddrs(v, as))
		}
	}
	return errors.Join(errs...)
}

// Learn records addresses of name with verdict v. dnsTTL extends the
// lifetime if larger than the configured minimum. The firewall is updated
// before Learn returns.
func (l *Learner) Learn(name string, v rules.Verdict, addrs []netip.Addr, dnsTTL time.Duration) error {
	if v == rules.None || len(addrs) == 0 {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	exp := l.now().Add(max(l.ttl, dnsTTL))
	d := newDelta()
	type pending struct {
		addr netip.Addr
		e    *entry
		nv   rules.Verdict
	}
	var updates []pending
	for _, a := range addrs {
		e := l.entries[a]
		if e == nil {
			d.add[v] = append(d.add[v], a)
			updates = append(updates, pending{a, nil, v})
			continue
		}
		nv := combine(e.verdict, v)
		if nv != e.verdict {
			d.del[e.verdict] = append(d.del[e.verdict], a)
			d.add[nv] = append(d.add[nv], a)
		}
		updates = append(updates, pending{a, e, nv})
	}
	if err := l.apply(d); err != nil {
		return err
	}
	for _, u := range updates {
		e := u.e
		if e == nil {
			e = &entry{names: map[string]rules.Verdict{}}
			l.entries[u.addr] = e
		}
		e.verdict = u.nv
		if _, ok := e.names[name]; ok || len(e.names) < maxNames {
			e.names[name] = v
		}
		if exp.After(e.expires) {
			e.expires = exp
		}
	}
	return nil
}

// Expire removes addresses whose lifetime ended.
func (l *Learner) Expire() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	d := newDelta()
	var gone []netip.Addr
	for a, e := range l.entries {
		if now.After(e.expires) {
			d.del[e.verdict] = append(d.del[e.verdict], a)
			gone = append(gone, a)
		}
	}
	if err := l.apply(d); err != nil {
		return err
	}
	for _, a := range gone {
		delete(l.entries, a)
	}
	if len(gone) > 0 {
		l.log.Debug("expired learned addresses", "count", len(gone))
	}
	return nil
}

// Reclassify re-evaluates every address against a new matcher (after a rules
// change), so existing addresses follow the new rules without waiting for
// applications to resolve the names again.
func (l *Learner) Reclassify(m *rules.Matcher) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	d := newDelta()
	type change struct {
		addr netip.Addr
		nv   rules.Verdict
	}
	var changes []change
	for a, e := range l.entries {
		nv := rules.None
		for n := range e.names {
			v, _ := m.Match(n)
			e.names[n] = v
			nv = combine(nv, v)
		}
		if nv == e.verdict {
			continue
		}
		d.del[e.verdict] = append(d.del[e.verdict], a)
		if nv != rules.None {
			d.add[nv] = append(d.add[nv], a)
		}
		changes = append(changes, change{a, nv})
	}
	if err := l.apply(d); err != nil {
		return err
	}
	for _, c := range changes {
		if c.nv == rules.None {
			delete(l.entries, c.addr)
		} else {
			l.entries[c.addr].verdict = c.nv
		}
	}
	if len(changes) > 0 {
		l.log.Info("reclassified learned addresses", "changed", len(changes))
	}
	return nil
}

// Counts returns how many addresses are currently learned per verdict.
func (l *Learner) Counts() (direct, vpn int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range l.entries {
		if e.verdict == rules.VPN {
			vpn++
		} else {
			direct++
		}
	}
	return
}

// NameFor returns a name that resolved to a with verdict v (the shortest,
// then alphabetically first), or "" if none is known.
func (l *Learner) NameFor(a netip.Addr, v rules.Verdict) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[a.Unmap()]
	if e == nil {
		return ""
	}
	best := ""
	for n, nv := range e.names {
		if nv == v && (best == "" || len(n) < len(best) || (len(n) == len(best) && n < best)) {
			best = n
		}
	}
	return best
}

// Run expires addresses periodically until ctx is done.
func (l *Learner) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := l.Expire(); err != nil {
				l.log.Warn("expiring learned addresses", "err", err)
			}
		}
	}
}
