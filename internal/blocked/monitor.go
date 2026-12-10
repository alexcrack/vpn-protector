package blocked

import (
	"log/slog"
	"sync"
	"time"
)

// Report kinds.
const (
	KindApp         = "app"
	KindDestination = "destination"
)

// RuleRef names a config rule (type and value as in the config).
type RuleRef struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// Report is the Blocked signal payload: packets of one app or to one
// destination dropped by the kill switch since the previous report.
type Report struct {
	Kind string `json:"kind"`
	// Name: the desktop app ID or program name (app), or the domain name
	// or address (destination).
	Name  string `json:"name"`
	AppID string `json:"app_id,omitempty"` // app: desktop app ID if known
	Addr  string `json:"addr,omitempty"`   // destination: the address
	// Rules made the traffic VPN-only; switching them to direct unblocks it.
	Rules []RuleRef `json:"rules"`
	Count int       `json:"count"`
	Since time.Time `json:"since"` // first packet in this report
}

func (r Report) key() string { return r.Kind + "\x00" + r.Name }

// Monitor aggregates dropped packets into reports. Resolve attributes a
// packet; Emit receives at most one report per app/destination per
// Interval. Each one is also logged, at most once per LogEvery.
type Monitor struct {
	Resolve  func(Flow) Report
	Emit     func(Report)
	Log      *slog.Logger
	Interval time.Duration // default 1s
	LogEvery time.Duration // default 1m

	now     func() time.Time
	mu      sync.Mutex
	pending map[string]*Report
	order   []string
	logged  map[string]time.Time
	flows   map[Flow]cachedReport // attribution cache (retransmits)
}

type cachedReport struct {
	r  Report
	at time.Time
}

const flowCacheTTL = 10 * time.Second

func (m *Monitor) init() {
	if m.pending == nil {
		m.pending, m.logged, m.flows = map[string]*Report{}, map[string]time.Time{}, map[Flow]cachedReport{}
	}
	if m.now == nil {
		m.now = time.Now
	}
	if m.Interval == 0 {
		m.Interval = time.Second
	}
	if m.LogEvery == 0 {
		m.LogEvery = time.Minute
	}
}

// Packet records one dropped packet (raw IP header from NFLOG).
func (m *Monitor) Packet(pkt []byte) {
	f, ok := ParseFlow(pkt)
	if !ok {
		return
	}
	m.mu.Lock()
	m.init()
	now := m.now()
	c, hit := m.flows[f]
	m.mu.Unlock()
	r := c.r
	if !hit || now.Sub(c.at) > flowCacheTTL {
		r = m.Resolve(f) // outside the lock: sock_diag and /proc lookups
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.flows) > 4096 {
		m.flows = map[Flow]cachedReport{}
	}
	if !hit || now.Sub(c.at) > flowCacheTTL {
		m.flows[f] = cachedReport{r, now}
	}
	k := r.key()
	p := m.pending[k]
	if p == nil {
		cp := r
		cp.Count, cp.Since = 0, now
		p = &cp
		m.pending[k] = p
		m.order = append(m.order, k)
	}
	p.Count++
}

// Flush emits the pending reports.
func (m *Monitor) Flush() {
	m.mu.Lock()
	m.init()
	now := m.now()
	var out []Report
	for _, k := range m.order {
		out = append(out, *m.pending[k])
	}
	m.pending, m.order = map[string]*Report{}, nil
	var toLog []Report
	for _, r := range out {
		if now.Sub(m.logged[r.key()]) >= m.LogEvery {
			m.logged[r.key()] = now
			toLog = append(toLog, r)
		}
	}
	for k, t := range m.logged {
		if now.Sub(t) > 10*m.LogEvery {
			delete(m.logged, k)
		}
	}
	m.mu.Unlock()
	for _, r := range toLog {
		if m.Log != nil {
			m.Log.Warn("kill switch blocked "+r.Name, "kind", r.Kind, "packets", r.Count)
		}
	}
	for _, r := range out {
		if m.Emit != nil {
			m.Emit(r)
		}
	}
}

// Tick flushes every Interval until stop is closed.
func (m *Monitor) Tick(stop <-chan struct{}) {
	m.mu.Lock()
	m.init()
	iv := m.Interval
	m.mu.Unlock()
	t := time.NewTicker(iv)
	defer t.Stop()
	for {
		select {
		case <-stop:
			m.Flush()
			return
		case <-t.C:
			m.Flush()
		}
	}
}
