package netwatch

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/vishvananda/netlink"

	"vpn-protector/internal/vpnstate"
)

// Watcher emits a fresh snapshot after every (debounced) network change and
// periodically as a safety net against missed events.
type Watcher struct {
	Log       *slog.Logger
	Collector *Collector
	// Quiet: emit once no event arrived for this long. MaxDelay caps the
	// wait during event storms. Resync forces a snapshot periodically.
	Quiet, MaxDelay, Resync time.Duration
}

func (w *Watcher) defaults() {
	if w.Log == nil {
		w.Log = slog.Default()
	}
	if w.Quiet == 0 {
		w.Quiet = 250 * time.Millisecond
	}
	if w.MaxDelay == 0 {
		w.MaxDelay = time.Second
	}
	if w.Resync == 0 {
		w.Resync = 30 * time.Second
	}
}

// Run blocks until ctx is done. emit is called from a single goroutine, first
// right away and then after each change. Collection errors are logged and
// retried on the next trigger.
func (w *Watcher) Run(ctx context.Context, emit func(vpnstate.Snapshot)) {
	w.defaults()
	trig := make(chan struct{}, 1)
	trigger := func() {
		select {
		case trig <- struct{}{}:
		default:
		}
	}

	go w.netlinkLoop(ctx, trigger)
	if w.Collector.NM != nil {
		go w.Collector.NM.Watch(ctx, trigger)
	}
	go func() {
		t := time.NewTicker(w.Resync)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				trigger()
			}
		}
	}()

	fire := func() {
		s, err := w.Collector.Collect(ctx)
		if err != nil {
			if ctx.Err() == nil {
				w.Log.Warn("collecting network state failed", "err", err)
			}
			return
		}
		emit(s)
	}
	fire()
	Debounce(ctx, trig, w.Quiet, w.MaxDelay, fire)
}

// Debounce calls fire after events on in have been quiet for `quiet`, but no
// later than `maxDelay` after the first event of a burst. It returns when ctx is
// done.
func Debounce(ctx context.Context, in <-chan struct{}, quiet, maxDelay time.Duration, fire func()) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-in:
		}
		deadline := time.Now().Add(maxDelay)
		timer := time.NewTimer(quiet)
	burst:
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-in:
				wait := min(quiet, time.Until(deadline))
				timer.Reset(max(wait, 0))
			case <-timer.C:
				break burst
			}
		}
		fire()
	}
}

// netlinkLoop subscribes to link, address and route changes in all tables and
// resubscribes after errors (e.g. ENOBUFS on event floods).
func (w *Watcher) netlinkLoop(ctx context.Context, trigger func()) {
	for ctx.Err() == nil {
		err := w.netlinkOnce(ctx, trigger)
		if ctx.Err() != nil {
			return
		}
		w.Log.Warn("netlink subscription lost; resubscribing", "err", err)
		trigger() // we may have missed events
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func (w *Watcher) netlinkOnce(ctx context.Context, trigger func()) error {
	done := make(chan struct{})
	defer close(done)
	errc := make(chan error, 3)
	onErr := func(err error) {
		select {
		case errc <- err:
		default:
		}
	}
	lch := make(chan netlink.LinkUpdate, 64)
	ach := make(chan netlink.AddrUpdate, 64)
	rch := make(chan netlink.RouteUpdate, 256)
	if err := netlink.LinkSubscribeWithOptions(lch, done, netlink.LinkSubscribeOptions{ErrorCallback: onErr}); err != nil {
		return err
	}
	if err := netlink.AddrSubscribeWithOptions(ach, done, netlink.AddrSubscribeOptions{ErrorCallback: onErr}); err != nil {
		return err
	}
	if err := netlink.RouteSubscribeWithOptions(rch, done, netlink.RouteSubscribeOptions{ErrorCallback: onErr}); err != nil {
		return err
	}
	closed := errors.New("netlink subscription closed")
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-errc:
			return err
		case _, ok := <-lch:
			if !ok {
				return closed
			}
			trigger()
		case _, ok := <-ach:
			if !ok {
				return closed
			}
			trigger()
		case _, ok := <-rch:
			if !ok {
				return closed
			}
			trigger()
		}
	}
}
