package geoip

import (
	"context"
	"crypto/md5"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var testLog = slog.New(slog.NewTextHandler(io.Discard, nil))

const sample = `2|ripencc|1796770799|261433|19700101|20261208|+0100
# comment
ripencc|*|ipv4|*|101454|summary
ripencc|*|ipv6|*|111292|summary
ripencc|BY|ipv4|178.120.0.0|65536|20090316|allocated|id1
ripencc|BY|ipv4|178.121.0.0|256|20090316|allocated|id1
ripencc|BY|ipv4|93.84.112.0|768|20090316|assigned|id1
ripencc|BY|ipv6|2a00:1760::|29|20090316|allocated|id1
ripencc|BY|ipv6|2a00:1760:100::|40|20090316|allocated|id1
ripencc|BY|asn|6697|1|19960101|allocated|id1
ripencc||ipv4|5.5.0.0|256||available|
ripencc|ZZ|ipv4|6.6.0.0|256||reserved|
ripencc|RU|ipv4|5.8.0.0|1024|20120101|allocated|id2
ripencc|ru|ipv4|9.9.9.0|256|20120101|allocated|bad-cc
ripencc|RU|ipv4|300.1.1.0|256|20120101|allocated|bad-ip
ripencc|RU|ipv4|255.255.255.0|512|20120101|allocated|overflow
`

func TestParse(t *testing.T) {
	d := Data{}
	n, err := Parse(strings.NewReader(sample), d)
	if err != nil || n != 6 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	d.Compact()
	by := d["BY"]
	// 178.120.0.0/16 contains 178.121.0.0/24? No: /16 covers 178.120.x only.
	want4 := []string{"93.84.112.0/23", "93.84.114.0/24", "178.120.0.0/16", "178.121.0.0/24"}
	if fmt.Sprint(by.V4) != fmt.Sprint(mustPrefixes(want4)) {
		t.Errorf("BY v4 %v", by.V4)
	}
	if len(by.V6) != 1 || by.V6[0].String() != "2a00:1760::/29" {
		t.Errorf("BY v6 %v (contained /40 must be dropped)", by.V6)
	}
	if len(d) != 2 || len(d["RU"].V4) != 1 {
		t.Errorf("countries %v", d)
	}
	for _, bad := range []string{"", "hello|world\n", "2|ripencc|x|1|a|b|c\nripencc|*|ipv4|*|0|summary\n"} {
		if _, err := Parse(strings.NewReader(bad), Data{}); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestRangeToPrefixes(t *testing.T) {
	for _, c := range []struct {
		start string
		count uint64
		want  string
	}{
		{"10.0.0.0", 256, "[10.0.0.0/24]"},
		{"10.0.0.0", 768, "[10.0.0.0/23 10.0.2.0/24]"},
		{"10.0.1.0", 768, "[10.0.1.0/24 10.0.2.0/23]"},
		{"10.0.0.1", 3, "[10.0.0.1/32 10.0.0.2/31]"},
		{"0.0.0.0", 1 << 32, "[0.0.0.0/0]"},
		{"255.255.255.255", 1, "[255.255.255.255/32]"},
	} {
		ps, ok := RangeToPrefixes(netip.MustParseAddr(c.start), c.count)
		if !ok || fmt.Sprint(ps) != c.want {
			t.Errorf("%s+%d = %v %v, want %s", c.start, c.count, ps, ok, c.want)
		}
	}
	if _, ok := RangeToPrefixes(netip.MustParseAddr("255.255.255.255"), 2); ok {
		t.Error("overflow accepted")
	}
}

func TestAggregate(t *testing.T) {
	got := aggregate4(mustPrefixes([]string{"10.0.1.0/24", "10.0.0.0/24", "10.0.0.128/25", "10.0.2.0/23", "192.168.0.0/24"}))
	if fmt.Sprint(got) != "[10.0.0.0/22 192.168.0.0/24]" {
		t.Fatalf("aggregate: %v", got)
	}
}

// TestRealFiles parses full RIR files when GEOIP_TESTDATA points at a
// directory with them (not committed: ~45 MB).
func TestRealFiles(t *testing.T) {
	dir := os.Getenv("GEOIP_TESTDATA")
	if dir == "" {
		t.Skip("set GEOIP_TESTDATA to a directory with delegated-*-extended-latest files")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "delegated-*"))
	d := Data{}
	start := time.Now()
	for _, f := range files {
		r, err := os.Open(f)
		must(t, err)
		n, err := Parse(r, d)
		r.Close()
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		t.Logf("%s: %d records", filepath.Base(f), n)
	}
	d.Compact()
	t.Logf("parsed %d files in %v, %d countries", len(files), time.Since(start), len(d))
	for _, cc := range []string{"BY", "RU", "US", "DE"} {
		c := d[cc]
		if c == nil || len(c.V4) == 0 {
			t.Fatalf("%s missing", cc)
		}
		t.Logf("%s: %d v4 prefixes, %d v6 prefixes", cc, len(c.V4), len(c.V6))
	}
	// Your ISP address seen in the live test belongs to BY.
	if !contains(d["BY"].V4, netip.MustParseAddr("178.121.72.89")) {
		t.Error("178.121.72.89 not in BY")
	}
}

func contains(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// rir is a fake registry server.
type rir struct {
	mu      sync.Mutex
	files   map[string]string // path -> body
	badMD5  map[string]bool
	down    bool
	fetches int
}

func (r *rir) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.down {
		http.Error(w, "maintenance", http.StatusServiceUnavailable)
		return
	}
	name, isMD5 := strings.CutSuffix(req.URL.Path, ".md5")
	body, ok := r.files[name]
	if !ok {
		http.NotFound(w, req)
		return
	}
	if isMD5 {
		sum := fmt.Sprintf("%x", md5.Sum([]byte(body)))
		if r.badMD5[name] {
			sum = strings.Repeat("0", 32)
		}
		fmt.Fprintf(w, "MD5 (%s) = %s\n", strings.TrimPrefix(name, "/"), sum)
		return
	}
	r.fetches++
	io.WriteString(w, body)
}

func TestStore(t *testing.T) {
	fake := &rir{files: map[string]string{
		"/a/delegated-ripencc-extended-latest": sample,
		"/b/delegated-arin-extended-latest":    "2|arin|1|1|x|y|z\narin|US|ipv4|8.8.8.0|256|20000101|allocated|id\n",
	}, badMD5: map[string]bool{}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	dir := t.TempDir()
	srcs := []string{srv.URL + "/a/delegated-ripencc-extended-latest", srv.URL + "/b/delegated-arin-extended-latest"}

	s := New(dir, srcs, testLog)
	must(t, s.Load()) // empty cache: no error, no data
	if s.HasData() || !s.Info().Oldest().IsZero() {
		t.Fatal("empty cache must have no data")
	}
	must(t, s.Refresh(context.Background()))
	if v4, _, ok := s.Lookup("US"); !ok || v4[0].String() != "8.8.8.0/24" {
		t.Fatalf("US %v %v", v4, ok)
	}
	if _, _, ok := s.Lookup("BY"); !ok {
		t.Fatal("BY missing")
	}
	if s.Info().Oldest().IsZero() {
		t.Fatal("Oldest not set")
	}
	arinFetch := s.Info().Sources[1].Fetched

	// Second refresh: ARIN checksum wrong, RIPE fine. ARIN's old copy stays.
	fake.mu.Lock()
	fake.badMD5["/b/delegated-arin-extended-latest"] = true
	fake.files["/a/delegated-ripencc-extended-latest"] = sample + "ripencc|DE|ipv4|5.1.0.0|256|20120101|allocated|x\n"
	fake.mu.Unlock()
	err := s.Refresh(context.Background())
	if err == nil || !strings.Contains(err.Error(), "MD5 mismatch") {
		t.Fatalf("want MD5 error, got %v", err)
	}
	if _, _, ok := s.Lookup("US"); !ok {
		t.Fatal("failed source must keep its cached data")
	}
	if _, _, ok := s.Lookup("DE"); !ok {
		t.Fatal("successful source must be updated")
	}
	info := s.Info()
	if info.Sources[1].Error == "" || info.Sources[0].Error != "" || !info.Sources[1].Fetched.Equal(arinFetch) {
		t.Fatalf("per-source state %+v", info.Sources)
	}
	if fake.fetches != 5 { // refresh 1: ripe+arin; refresh 2: ripe + arin twice (retry after mismatch)
		t.Fatalf("fetches = %d", fake.fetches)
	}

	// Offline: everything fails, data stays; a new store loads the cache.
	fake.mu.Lock()
	fake.down = true
	fake.mu.Unlock()
	if err := s.Refresh(context.Background()); err == nil {
		t.Fatal("expected error while offline")
	}
	if _, _, ok := s.Lookup("DE"); !ok {
		t.Fatal("data lost while offline")
	}
	s2 := New(dir, srcs, testLog)
	must(t, s2.Load())
	if _, _, ok := s2.Lookup("DE"); !ok || s2.Info().Oldest().IsZero() || s2.Info().Sources[1].Error == "" {
		t.Fatalf("reload from cache: %+v", s2.Info())
	}

	// A file that verifies but is not a stats file is rejected.
	fake.mu.Lock()
	fake.down = false
	fake.badMD5 = map[string]bool{}
	fake.files["/a/delegated-ripencc-extended-latest"] = "<html>captive portal</html>"
	fake.mu.Unlock()
	if err := s.Refresh(context.Background()); err == nil {
		t.Fatal("HTML accepted as stats file")
	}
	if _, _, ok := s.Lookup("DE"); !ok {
		t.Fatal("rejected download replaced the cache")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".download-*")); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}

func mustPrefixes(ss []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
