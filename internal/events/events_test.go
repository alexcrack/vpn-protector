package events

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestHandler(t *testing.T) {
	var buf bytes.Buffer
	l := New(3)
	var live []Event
	l.Subscribe(func(e Event) { live = append(live, e) })
	log := slog.New(l.Handler(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}), slog.LevelInfo))

	log.Debug("noise")
	log.With("component", "dns").WithGroup("up").Info("switched", "name", "udp://1.1.1.1:53", "n", 3)
	log.Warn("failed", "err", errors.New("boom"), "after", 1500*time.Millisecond, "ifs", []string{"a", "b"},
		slog.Group("g", "x", true))

	if !strings.Contains(buf.String(), "noise") {
		t.Fatal("debug records must still reach the wrapped handler")
	}
	evs := l.Since(0)
	if len(evs) != 2 || len(live) != 2 {
		t.Fatalf("events %v live %v", evs, live)
	}
	a := evs[0].Attrs
	if evs[0].ID != 1 || a["component"] != "dns" || a["up.name"] != "udp://1.1.1.1:53" || a["up.n"] != int64(3) {
		t.Errorf("attrs %v", a)
	}
	b := evs[1].Attrs
	if evs[1].Level != "WARN" || b["err"] != "boom" || b["after"] != "1.5s" || b["g.x"] != true || len(b["ifs"].([]string)) != 2 {
		t.Errorf("attrs %v", b)
	}
}

func TestRing(t *testing.T) {
	l := New(3)
	log := slog.New(l.Handler(slog.DiscardHandler, slog.LevelInfo))
	for i := range 5 {
		log.Info("e", "i", i)
	}
	evs := l.Since(0)
	if len(evs) != 3 || evs[0].ID != 3 || evs[2].ID != 5 {
		t.Fatalf("ring %v", evs)
	}
	if got := l.Since(4); len(got) != 1 || got[0].ID != 5 {
		t.Fatalf("since 4: %v", got)
	}
	if got := l.Since(5); got == nil || len(got) != 0 {
		t.Fatal("since latest must be an empty, non-nil slice")
	}
}
