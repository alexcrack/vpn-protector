package learn

import (
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"vpn-protector/internal/rules"
)

// fakeSink mirrors firewall sets and records the call order.
type fakeSink struct {
	sets  map[rules.Verdict]map[netip.Addr]bool
	calls []string
	fail  bool
}

func newSink() *fakeSink {
	return &fakeSink{sets: map[rules.Verdict]map[netip.Addr]bool{rules.Direct: {}, rules.VPN: {}}}
}

func (s *fakeSink) AddAddrs(v rules.Verdict, as []netip.Addr) error {
	if s.fail {
		return errors.New("netlink: EPERM")
	}
	for _, a := range as {
		s.sets[v][a] = true
	}
	s.calls = append(s.calls, "add "+v.String())
	return nil
}

func (s *fakeSink) DelAddrs(v rules.Verdict, as []netip.Addr) error {
	if s.fail {
		return errors.New("netlink: EPERM")
	}
	for _, a := range as {
		delete(s.sets[v], a)
	}
	s.calls = append(s.calls, "del "+v.String())
	return nil
}

func (s *fakeSink) in(v rules.Verdict, a string) bool { return s.sets[v][netip.MustParseAddr(a)] }

var log = slog.New(slog.NewTextHandler(io.Discard, nil))

func addrs(ss ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func TestLearnExpire(t *testing.T) {
	sink := newSink()
	l := New(sink, time.Hour, log)
	now := time.Unix(1_000_000, 0)
	l.now = func() time.Time { return now }

	if err := l.Learn("www.youtube.com.", rules.Direct, addrs("1.2.3.4", "2001:db8::1"), 300*time.Second); err != nil {
		t.Fatal(err)
	}
	if !sink.in(rules.Direct, "1.2.3.4") || !sink.in(rules.Direct, "2001:db8::1") {
		t.Fatal("addresses not added")
	}
	if err := l.Learn("x.", rules.None, addrs("9.9.9.9"), 0); err != nil || len(l.entries) != 2 {
		t.Fatal("verdict None must be ignored")
	}

	// A DNS TTL above the configured minimum extends the lifetime.
	if err := l.Learn("i.ytimg.com.", rules.Direct, addrs("5.6.7.8"), 3*time.Hour); err != nil {
		t.Fatal(err)
	}
	now = now.Add(61 * time.Minute)
	must(t, l.Expire())
	if sink.in(rules.Direct, "1.2.3.4") || !sink.in(rules.Direct, "5.6.7.8") {
		t.Fatalf("expiry: %v", sink.sets)
	}

	// Looking an address up again refreshes it: learned at T (expires T+1h),
	// refreshed at T+50m (expires T+1h50m), still present at T+1h20m.
	must(t, l.Learn("r.ytimg.com.", rules.Direct, addrs("8.8.4.4"), time.Second))
	now = now.Add(50 * time.Minute)
	must(t, l.Learn("r.ytimg.com.", rules.Direct, addrs("8.8.4.4"), time.Second))
	now = now.Add(30 * time.Minute)
	must(t, l.Expire())
	if !sink.in(rules.Direct, "8.8.4.4") {
		t.Fatal("refreshed address expired too early")
	}
	if d, v := l.Counts(); d != 2 || v != 0 {
		t.Fatalf("counts = %d,%d", d, v)
	}
	now = now.Add(time.Hour)
	must(t, l.Expire())
	if sink.in(rules.Direct, "8.8.4.4") {
		t.Fatal("address must expire after its refreshed lifetime")
	}
}

func TestSharedAddressPrefersVPN(t *testing.T) {
	sink := newSink()
	l := New(sink, time.Hour, log)
	must(t, l.Learn("youtube.com.", rules.Direct, addrs("142.250.1.1"), 0))
	must(t, l.Learn("secret.example.", rules.VPN, addrs("142.250.1.1"), 0))
	if sink.in(rules.Direct, "142.250.1.1") || !sink.in(rules.VPN, "142.250.1.1") {
		t.Fatalf("shared address must move to VPN: %v", sink.sets)
	}
	// Removal before addition: never in both sets.
	if got := sink.calls[len(sink.calls)-2:]; !slices.Equal(got, []string{"del direct", "add vpn"}) {
		t.Fatalf("call order %v", got)
	}
	// A later direct lookup does not downgrade it.
	must(t, l.Learn("youtube.com.", rules.Direct, addrs("142.250.1.1"), 0))
	if !sink.in(rules.VPN, "142.250.1.1") {
		t.Fatal("address left VPN set")
	}
}

func TestReclassify(t *testing.T) {
	sink := newSink()
	l := New(sink, time.Hour, log)
	must(t, l.Learn("www.youtube.com.", rules.Direct, addrs("1.1.1.1"), 0))
	must(t, l.Learn("ya.ru.", rules.Direct, addrs("2.2.2.2"), 0))
	must(t, l.Learn("vk.ru.", rules.VPN, addrs("3.3.3.3"), 0))

	// New rules: youtube removed, "ru" switched to VPN, vk.ru unchanged.
	must(t, l.Reclassify(rules.NewMatcher(nil, []string{"ru"})))
	if sink.in(rules.Direct, "1.1.1.1") || len(l.entries) != 2 {
		t.Errorf("unlisted name must be dropped: %v", sink.sets)
	}
	if !sink.in(rules.VPN, "2.2.2.2") || sink.in(rules.Direct, "2.2.2.2") || !sink.in(rules.VPN, "3.3.3.3") {
		t.Errorf("reclassification wrong: %v", sink.sets)
	}
}

func TestSinkFailureLeavesStateUnchanged(t *testing.T) {
	sink := newSink()
	l := New(sink, time.Hour, log)
	sink.fail = true
	if err := l.Learn("a.ru.", rules.Direct, addrs("4.4.4.4"), 0); err == nil {
		t.Fatal("expected error")
	}
	if len(l.entries) != 0 {
		t.Fatal("failed learn must not be recorded")
	}
	sink.fail = false
	must(t, l.Learn("a.ru.", rules.Direct, addrs("4.4.4.4"), 0))
	if !sink.in(rules.Direct, "4.4.4.4") {
		t.Fatal("retry did not add the address")
	}
}

func TestNameLimit(t *testing.T) {
	l := New(newSink(), time.Hour, log)
	for i := range 100 {
		must(t, l.Learn(string(rune('a'+i%26))+string(rune('a'+i/26))+".googlevideo.com.", rules.Direct, addrs("7.7.7.7"), 0))
	}
	if n := len(l.entries[netip.MustParseAddr("7.7.7.7")].names); n != maxNames {
		t.Fatalf("names per address = %d", n)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestNameFor(t *testing.T) {
	l := New(newSink(), time.Minute, slog.New(slog.DiscardHandler))
	must(t, l.Learn("www.chatgpt.com", rules.VPN, addrs("1.2.3.4"), 0))
	must(t, l.Learn("chatgpt.com", rules.VPN, addrs("1.2.3.4"), 0))
	must(t, l.Learn("cdn.example", rules.Direct, addrs("1.2.3.4"), 0))
	if got := l.NameFor(netip.MustParseAddr("1.2.3.4"), rules.VPN); got != "chatgpt.com" {
		t.Errorf("NameFor = %q", got)
	}
	if got := l.NameFor(netip.MustParseAddr("::ffff:1.2.3.4"), rules.VPN); got != "chatgpt.com" {
		t.Errorf("mapped NameFor = %q", got)
	}
	if got := l.NameFor(netip.MustParseAddr("5.6.7.8"), rules.VPN); got != "" {
		t.Errorf("unknown NameFor = %q", got)
	}
}
