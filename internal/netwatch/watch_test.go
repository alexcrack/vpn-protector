package netwatch

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestDebounceCoalescesBurst(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	in := make(chan struct{}, 1)
	var fired atomic.Int32
	done := make(chan struct{})
	go func() { Debounce(ctx, in, 30*time.Millisecond, time.Second, func() { fired.Add(1) }); close(done) }()

	for range 10 { // burst well inside the quiet window
		in <- struct{}{}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(150 * time.Millisecond)
	if n := fired.Load(); n != 1 {
		t.Fatalf("burst fired %d times, want 1", n)
	}
	in <- struct{}{}
	time.Sleep(150 * time.Millisecond)
	if n := fired.Load(); n != 2 {
		t.Fatalf("second event: fired %d times, want 2", n)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Debounce did not return after cancel")
	}
}

func TestDebounceMaxDelay(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	in := make(chan struct{}, 1)
	firedAt := make(chan time.Time, 10)
	go Debounce(ctx, in, 50*time.Millisecond, 120*time.Millisecond, func() { firedAt <- time.Now() })

	start := time.Now()
	stop := time.After(400 * time.Millisecond)
loop: // continuous storm: events every 10ms never leave a quiet gap
	for {
		select {
		case <-stop:
			break loop
		case in <- struct{}{}:
		default:
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case at := <-firedAt:
		if d := at.Sub(start); d > 250*time.Millisecond {
			t.Fatalf("first fire after %v, max delay not honoured", d)
		}
	default:
		t.Fatal("never fired during a continuous event storm")
	}
}
