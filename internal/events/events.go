// Package events keeps the daemon's recent log records (info and above) in a
// ring buffer, for GetEvents backfill and the live Event signal.
package events

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

type Event struct {
	ID      uint64         `json:"id"`
	Time    time.Time      `json:"time"`
	Level   string         `json:"level"`
	Message string         `json:"message"`
	Attrs   map[string]any `json:"attrs,omitempty"`
}

// Log is a bounded, thread-safe event history.
type Log struct {
	mu   sync.Mutex
	ring []Event
	size int
	next uint64
	sub  func(Event)
}

func New(size int) *Log { return &Log{size: size, next: 1} }

// Subscribe sets the function called (outside the lock) for every new event.
func (l *Log) Subscribe(f func(Event)) {
	l.mu.Lock()
	l.sub = f
	l.mu.Unlock()
}

func (l *Log) add(e Event) {
	l.mu.Lock()
	e.ID = l.next
	l.next++
	if len(l.ring) >= l.size {
		copy(l.ring, l.ring[1:])
		l.ring = l.ring[:len(l.ring)-1]
	}
	l.ring = append(l.ring, e)
	sub := l.sub
	l.mu.Unlock()
	if sub != nil {
		sub(e)
	}
}

// Since returns events with ID > id, oldest first.
func (l *Log) Since(id uint64) []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []Event{}
	for _, e := range l.ring {
		if e.ID > id {
			out = append(out, e)
		}
	}
	return out
}

// Handler returns a slog.Handler that passes records to next and records
// those at level >= min as events.
func (l *Log) Handler(next slog.Handler, min slog.Level) slog.Handler {
	return &handler{next: next, log: l, min: min}
}

type handler struct {
	next   slog.Handler
	log    *Log
	min    slog.Level
	attrs  []slog.Attr // already prefixed with groups
	prefix string
}

func (h *handler) Enabled(ctx context.Context, lv slog.Level) bool {
	return lv >= h.min || h.next.Enabled(ctx, lv)
}

func (h *handler) Handle(ctx context.Context, r slog.Record) error {
	var err error
	if h.next.Enabled(ctx, r.Level) {
		err = h.next.Handle(ctx, r)
	}
	if r.Level >= h.min {
		e := Event{Time: r.Time, Level: r.Level.String(), Message: r.Message}
		if r.NumAttrs()+len(h.attrs) > 0 {
			e.Attrs = map[string]any{}
			for _, a := range h.attrs {
				put(e.Attrs, "", a)
			}
			r.Attrs(func(a slog.Attr) bool { put(e.Attrs, h.prefix, a); return true })
		}
		h.log.add(e)
	}
	return err
}

func (h *handler) WithAttrs(as []slog.Attr) slog.Handler {
	n := *h
	n.next = h.next.WithAttrs(as)
	n.attrs = append([]slog.Attr{}, h.attrs...)
	for _, a := range as {
		n.attrs = append(n.attrs, slog.Attr{Key: h.prefix + a.Key, Value: a.Value})
	}
	return &n
}

func (h *handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	n := *h
	n.next = h.next.WithGroup(name)
	n.prefix = h.prefix + name + "."
	return &n
}

// put stores an attribute as a JSON-friendly value; groups are flattened
// into dotted keys.
func put(m map[string]any, prefix string, a slog.Attr) {
	v := a.Value.Resolve()
	key := prefix + a.Key
	switch v.Kind() {
	case slog.KindGroup:
		p := prefix
		if a.Key != "" {
			p = key + "."
		}
		for _, g := range v.Group() {
			put(m, p, g)
		}
	case slog.KindString, slog.KindInt64, slog.KindUint64, slog.KindFloat64, slog.KindBool:
		m[key] = v.Any()
	case slog.KindDuration:
		m[key] = v.Duration().String()
	case slog.KindTime:
		m[key] = v.Time()
	default:
		switch x := v.Any().(type) {
		case []string:
			m[key] = x
		case error:
			m[key] = x.Error()
		default:
			m[key] = fmt.Sprint(x)
		}
	}
}
