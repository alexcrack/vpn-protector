package daemon

import (
	"context"
	"errors"
	"log/slog"
	"slices"

	"vpn-protector/internal/api"
	"vpn-protector/internal/appwatch"
	"vpn-protector/internal/config"
	"vpn-protector/internal/firewall"
	"vpn-protector/internal/rules"
)

// appsStack runs the app watcher (docs/PLAN.md §5.4).
type appsStack struct {
	log      *slog.Logger
	w        *appwatch.Watcher
	conn     *appwatch.Connector // nil: periodic rescans only
	cancel   context.CancelFunc
	done     chan struct{}
	apps     map[rules.Verdict][]string
	nRules   int
	watching bool
}

// startApps adopts cgroups left by a crashed run, applies the app rules
// and follows process starts.
func startApps(ctx context.Context, cfg *config.Config, fw *firewall.Firewall, log *slog.Logger) *appsStack {
	a := &appsStack{log: log, done: make(chan struct{})}
	a.w = appwatch.New(fw, appwatch.Options{MaxLevel: firewall.MaxCgroupLevel, Log: log})
	if err := a.w.Adopt(); err != nil {
		log.Warn("app cgroups from a previous run", "err", err)
	}
	conn, err := appwatch.ListenConnector()
	if err != nil {
		log.Error("cannot follow process starts; app rules apply only at periodic rescans (every 30s)", "err", err)
	} else {
		a.conn, a.watching = conn, true
	}
	a.reconfigure(cfg)
	ctx, a.cancel = context.WithCancel(ctx)
	go func() {
		defer close(a.done)
		_ = a.w.Run(ctx, a.conn)
	}()
	return a
}

func appRules(cfg *config.Config) (map[rules.Verdict][]string, int) {
	apps := rules.Compile(cfg).Apps
	n := 0
	for v := range apps {
		slices.Sort(apps[v])
		n += len(apps[v])
	}
	return apps, n
}

// reconfigure applies changed app rules (no-op otherwise: a rescan moves
// processes and may close connections).
func (a *appsStack) reconfigure(cfg *config.Config) {
	apps, n := appRules(cfg)
	if a.apps != nil && slices.Equal(apps[rules.Direct], a.apps[rules.Direct]) &&
		slices.Equal(apps[rules.VPN], a.apps[rules.VPN]) {
		return
	}
	a.apps, a.nRules = apps, n
	a.w.SetRules(appwatch.NewMatcher(apps))
	st := a.w.Stats()
	a.log.Info("app rules applied", "rules", n, "cgroups", st.Cgroups, "desktop_apps", st.Units)
}

func (a *appsStack) status() api.AppsStatus {
	return api.AppsStatus{Rules: a.nRules, Watching: a.watching, Stats: a.w.Stats()}
}

// stop moves every process back to its own cgroup.
func (a *appsStack) stop() error {
	a.cancel()
	<-a.done
	var errs []error
	if a.conn != nil {
		errs = append(errs, a.conn.Close())
	}
	errs = append(errs, a.w.Close())
	return errors.Join(errs...)
}
