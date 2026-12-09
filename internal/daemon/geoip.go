package daemon

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"vpn-protector/internal/api"
	"vpn-protector/internal/config"
	"vpn-protector/internal/geoip"
	"vpn-protector/internal/rules"
)

// geoRetry is the delay before retrying sources that failed to download.
const geoRetry = time.Hour

func (d *Daemon) newGeoStore(c *config.Config) *geoip.Store {
	s := geoip.New(filepath.Join(d.stateDir, "geoip"), slices.Clone(c.GeoIP.Sources), d.log)
	if err := s.Load(); err != nil {
		d.log.Warn("GeoIP cache is partly unreadable; it will be downloaded again", "err", err)
	}
	return s
}

// countriesUsed lists the countries referenced by enabled rules.
func countriesUsed(c *config.Config) []string {
	var out []string
	for _, r := range c.Rules {
		if r.Enabled && r.Type == config.RuleCountry {
			out = append(out, r.Value)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (d *Daemon) geoNextLocked() time.Time {
	return geoNext(d.geo.Info(), len(countriesUsed(d.cfg)) > 0,
		time.Duration(d.cfg.GeoIP.RefreshHours)*time.Hour, d.now())
}

// geoNext computes when the next refresh is due: never without country
// rules; now if a source has no data, else when the oldest source is
// `every` old. After a failed attempt, never sooner than geoRetry after it
// (no tight retry loop while a registry is down).
func geoNext(info geoip.Info, needed bool, every time.Duration, now time.Time) time.Time {
	if !needed {
		return time.Time{}
	}
	oldest := info.Oldest()
	next := now
	if !oldest.IsZero() {
		next = oldest.Add(every)
	}
	failed := slices.ContainsFunc(info.Sources, func(s geoip.SourceInfo) bool { return s.Error != "" })
	if !info.LastAttempt.IsZero() && (failed || oldest.IsZero()) {
		if retry := info.LastAttempt.Add(geoRetry); retry.After(next) {
			next = retry
		}
	}
	return next
}

// kickGeo makes the loop re-evaluate its schedule (force: refresh now).
func (d *Daemon) kickGeo(force bool) {
	if force {
		d.geoForce.Store(true)
	}
	select {
	case d.geoKick <- struct{}{}:
	default: // a kick is already pending
	}
}

// RefreshGeoIP implements api.Backend.
func (d *Daemon) RefreshGeoIP() error {
	d.kickGeo(true)
	return nil
}

func (d *Daemon) geoLoop(ctx context.Context) {
	for {
		d.mu.Lock()
		next := d.geoNextLocked()
		d.geoNext = next
		d.mu.Unlock()

		var timer *time.Timer
		var fire <-chan time.Time
		if !next.IsZero() {
			timer = time.NewTimer(max(time.Until(next), 0))
			fire = timer.C
		}
		due := false
		select {
		case <-ctx.Done():
		case <-d.geoKick:
			due = d.geoForce.Swap(false)
		case <-fire:
			due = true
			d.geoForce.Store(false)
		}
		if timer != nil {
			timer.Stop()
		}
		if ctx.Err() != nil {
			return
		}
		if due {
			d.refreshGeo(ctx)
		}
	}
}

func (d *Daemon) refreshGeo(ctx context.Context) {
	d.mu.Lock()
	store := d.geo
	d.geoRefreshing = true
	d.notifyStatusLocked()
	d.mu.Unlock()
	d.log.Info("GeoIP download started", "sources", len(store.Info().Sources))

	rctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	err := store.Refresh(rctx)
	cancel()

	d.mu.Lock()
	defer d.mu.Unlock()
	d.geoRefreshing = false
	if store != d.geo { // sources changed meanwhile; the new store refreshes itself
		d.notifyStatusLocked()
		return
	}
	if aerr := d.applyFirewall(); aerr != nil {
		d.log.Error("applying GeoIP data to the firewall failed", "err", aerr)
	}
	used := countriesUsed(d.cfg)
	if err != nil {
		d.log.Warn("GeoIP download incomplete; using cached data for failed sources", "err", err, "missing_countries", d.geoMissing)
	} else {
		d.log.Info("GeoIP data updated", "countries_in_rules", used, "missing_countries", d.geoMissing)
	}
	d.notifyStatusLocked()
}

func (d *Daemon) notifyStatusLocked() {
	if d.srv != nil {
		d.srv.EmitStatus(d.statusLocked())
	}
}

func (d *Daemon) geoStatusLocked() api.GeoIPStatus {
	info := d.geo.Info()
	st := api.GeoIPStatus{
		Updated: info.Oldest(), LastAttempt: info.LastAttempt, NextRefresh: d.geoNext,
		Refreshing: d.geoRefreshing, Sources: info.Sources, Countries: []api.CountryStatus{},
	}
	rs := rules.Compile(d.cfg)
	for _, v := range []rules.Verdict{rules.Direct, rules.VPN} {
		for _, cc := range rs.Countries[v] {
			v4, v6, ok := d.geo.Lookup(cc)
			st.Countries = append(st.Countries, api.CountryStatus{
				Code: cc, Action: v.String(), V4: len(v4), V6: len(v6), Missing: !ok,
			})
		}
	}
	return st
}

func (d *Daemon) geoProblemsLocked(st api.GeoIPStatus) []string {
	var out []string
	for _, c := range st.Countries {
		if !c.Missing {
			continue
		}
		if !d.geo.HasData() {
			out = append(out, fmt.Sprintf("country rule %s is inactive until GeoIP data is downloaded", c.Code))
		} else {
			out = append(out, fmt.Sprintf("country %s does not appear in the GeoIP data: its rule matches nothing", c.Code))
		}
	}
	if len(st.Countries) > 0 {
		var failed int
		for _, s := range st.Sources {
			if s.Error != "" {
				failed++
			}
		}
		if failed > 0 {
			out = append(out, fmt.Sprintf("GeoIP: %d of %d sources failed to download; cached data is used where available", failed, len(st.Sources)))
		}
	}
	return out
}
