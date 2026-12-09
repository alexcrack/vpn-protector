package daemon

import (
	"testing"
	"time"

	"vpn-protector/internal/config"
	"vpn-protector/internal/geoip"
)

func TestGeoNext(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	week := 7 * 24 * time.Hour
	ok := func(age time.Duration) geoip.SourceInfo { return geoip.SourceInfo{Fetched: now.Add(-age)} }
	bad := func(age time.Duration) geoip.SourceInfo {
		s := geoip.SourceInfo{Error: "HTTP 503"}
		if age >= 0 {
			s.Fetched = now.Add(-age)
		}
		return s
	}
	for _, c := range []struct {
		name   string
		info   geoip.Info
		needed bool
		want   time.Time
	}{
		{"no country rules", geoip.Info{Sources: []geoip.SourceInfo{bad(-1)}}, false, time.Time{}},
		{"never downloaded", geoip.Info{Sources: []geoip.SourceInfo{{}, {}}}, true, now},
		{"fresh", geoip.Info{LastAttempt: now.Add(-2 * 24 * time.Hour), Sources: []geoip.SourceInfo{ok(2 * 24 * time.Hour), ok(time.Hour)}}, true, now.Add(5 * 24 * time.Hour)},
		{"stale", geoip.Info{LastAttempt: now.Add(-8 * 24 * time.Hour), Sources: []geoip.SourceInfo{ok(8 * 24 * time.Hour)}}, true, now.Add(-24 * time.Hour)},
		{"first download failed 10m ago", geoip.Info{LastAttempt: now.Add(-10 * time.Minute), Sources: []geoip.SourceInfo{bad(-1), ok(10 * time.Minute)}}, true, now.Add(50 * time.Minute)},
		{"stale source keeps failing", geoip.Info{LastAttempt: now.Add(-time.Minute), Sources: []geoip.SourceInfo{bad(9 * 24 * time.Hour), ok(time.Minute)}}, true, now.Add(59 * time.Minute)},
		{"forced refresh failed, cache fresh", geoip.Info{LastAttempt: now, Sources: []geoip.SourceInfo{bad(24 * time.Hour)}}, true, now.Add(6 * 24 * time.Hour)},
	} {
		if got := geoNext(c.info, c.needed, week, now); !got.Equal(c.want) {
			t.Errorf("%s: next %v, want %v", c.name, got, c.want)
		}
	}
}

func TestCountriesUsed(t *testing.T) {
	c := config.Default()
	c.Rules = append(c.Rules,
		config.Rule{Type: config.RuleCountry, Value: "RU", Action: config.ActionDirect, Enabled: true},
		config.Rule{Type: config.RuleCountry, Value: "BY", Action: config.ActionVPN, Enabled: true},
		config.Rule{Type: config.RuleCountry, Value: "DE", Action: config.ActionVPN, Enabled: false},
	)
	if got := countriesUsed(c); len(got) != 2 || got[0] != "BY" || got[1] != "RU" {
		t.Fatalf("countriesUsed = %v", got)
	}
}
