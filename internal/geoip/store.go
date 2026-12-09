package geoip

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// maxFile bounds one download (the largest RIR file is ~20 MB).
const maxFile = 256 << 20

// SourceInfo describes one statistics file in the cache.
type SourceInfo struct {
	URL string `json:"url"`
	// Fetched is when the cached copy was downloaded (zero: never).
	Fetched time.Time `json:"fetched"`
	Size    int64     `json:"size"`
	MD5     string    `json:"md5"`
	Records int       `json:"records"`
	// Error of the last attempt for this source, if it failed.
	Error string `json:"error,omitempty"`
}

// Info is the cache state, persisted as meta.json.
type Info struct {
	LastAttempt time.Time    `json:"last_attempt"`
	Sources     []SourceInfo `json:"sources"`
}

// Oldest returns the fetch time of the oldest source in use (zero if any
// source has no data).
func (i Info) Oldest() time.Time {
	var t time.Time
	for _, s := range i.Sources {
		if s.Fetched.IsZero() {
			return time.Time{}
		}
		if t.IsZero() || s.Fetched.Before(t) {
			t = s.Fetched
		}
	}
	return t
}

// Store owns the cache directory and the parsed data.
type Store struct {
	dir     string
	sources []string
	client  *http.Client
	log     *slog.Logger
	now     func() time.Time

	refreshMu sync.Mutex // one refresh at a time

	mu   sync.RWMutex
	data Data
	info Info
}

// New creates a store; Load fills it from the cache.
func New(dir string, sources []string, log *slog.Logger) *Store {
	return &Store{
		dir: dir, sources: sources, log: log, now: time.Now,
		client: &http.Client{Timeout: 5 * time.Minute},
		data:   Data{},
	}
}

func fileName(src string) string {
	if u, err := url.Parse(src); err == nil && path.Base(u.Path) != "" && path.Base(u.Path) != "/" {
		return path.Base(u.Path)
	}
	return fmt.Sprintf("%x", md5.Sum([]byte(src)))
}

// Load parses the cached files of the configured sources. A missing cache
// is not an error (no data until the first refresh).
func (s *Store) Load() error {
	var info Info
	if b, err := os.ReadFile(filepath.Join(s.dir, "meta.json")); err == nil {
		_ = json.Unmarshal(b, &info)
	}
	data, srcs, err := s.parseCache(info)
	s.mu.Lock()
	s.data, s.info = data, Info{LastAttempt: info.LastAttempt, Sources: srcs}
	s.mu.Unlock()
	return err
}

// parseCache parses every configured source's cached file. Sources without
// a usable file keep a zero Fetched time.
func (s *Store) parseCache(prev Info) (Data, []SourceInfo, error) {
	byURL := map[string]SourceInfo{}
	for _, si := range prev.Sources {
		byURL[si.URL] = si
	}
	data := Data{}
	var srcs []SourceInfo
	var errs []error
	for _, src := range s.sources {
		si := byURL[src]
		si.URL = src
		f, err := os.Open(filepath.Join(s.dir, fileName(src)))
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
			si.Fetched, si.Records = time.Time{}, 0
			srcs = append(srcs, si)
			continue
		}
		n, err := Parse(f, data)
		f.Close()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", fileName(src), err))
			si.Fetched, si.Records = time.Time{}, 0
		} else {
			si.Records = n
			if si.Fetched.IsZero() { // cache without meta.json
				if st, err := os.Stat(filepath.Join(s.dir, fileName(src))); err == nil {
					si.Fetched = st.ModTime()
				}
			}
		}
		srcs = append(srcs, si)
	}
	data.Compact()
	return data, srcs, errors.Join(errs...)
}

// Refresh downloads every source (verified against its .md5), keeps the
// previous file of any source that fails, and re-parses the cache.
// The returned error lists failed sources; data from the others is used.
func (s *Store) Refresh(ctx context.Context) error {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return err
	}
	s.mu.RLock()
	prev := s.info
	s.mu.RUnlock()
	byURL := map[string]SourceInfo{}
	for _, si := range prev.Sources {
		byURL[si.URL] = si
	}

	var errs []error
	var srcs []SourceInfo
	for _, src := range s.sources {
		si := byURL[src]
		si.URL = src
		size, sum, err := s.fetch(ctx, src)
		if err != nil {
			si.Error = err.Error()
			errs = append(errs, fmt.Errorf("%s: %w", src, err))
			s.log.Warn("GeoIP download failed; keeping the cached copy", "source", src, "err", err)
		} else {
			si.Error, si.Fetched, si.Size, si.MD5 = "", s.now(), size, sum
			s.log.Debug("GeoIP source downloaded", "source", src, "bytes", size)
		}
		srcs = append(srcs, si)
		if ctx.Err() != nil {
			break
		}
	}
	info := Info{LastAttempt: s.now(), Sources: srcs}
	data, parsed, perr := s.parseCache(info)
	for i := range parsed {
		if i < len(srcs) {
			parsed[i].Error = srcs[i].Error
		}
	}
	info.Sources = parsed
	if b, err := json.MarshalIndent(info, "", "  "); err == nil {
		_ = writeAtomic(filepath.Join(s.dir, "meta.json"), b)
	}
	s.mu.Lock()
	s.data, s.info = data, info
	s.mu.Unlock()
	return errors.Join(append(errs, perr)...)
}

var md5Re = regexp.MustCompile(`\b[0-9a-fA-F]{32}\b`)

// fetch downloads src and src.md5; the file replaces the cached copy only
// if the checksum matches. One retry covers the file being replaced
// between the two downloads.
func (s *Store) fetch(ctx context.Context, src string) (int64, string, error) {
	var lastErr error
	for range 2 {
		want, err := s.get(ctx, src+".md5", 4096, nil)
		if err != nil {
			return 0, "", fmt.Errorf("checksum: %w", err)
		}
		sum := md5Re.FindString(string(want))
		if sum == "" {
			return 0, "", errors.New("checksum file has no MD5")
		}
		tmp, err := os.CreateTemp(s.dir, ".download-*")
		if err != nil {
			return 0, "", err
		}
		h := md5.New()
		_, err = s.get(ctx, src, maxFile, io.MultiWriter(tmp, h))
		size, _ := tmp.Seek(0, io.SeekCurrent)
		cerr := tmp.Close()
		if err == nil {
			err = cerr
		}
		got := hex.EncodeToString(h.Sum(nil))
		if err == nil && !strings.EqualFold(got, sum) {
			err = fmt.Errorf("MD5 mismatch: got %s, want %s", got, sum)
		}
		if err == nil {
			// Reject a file that verifies but is not a stats file.
			var f *os.File
			if f, err = os.Open(tmp.Name()); err == nil {
				_, err = Parse(f, Data{})
				f.Close()
			}
		}
		if err == nil {
			err = os.Rename(tmp.Name(), filepath.Join(s.dir, fileName(src)))
		}
		if err == nil {
			return size, got, nil
		}
		os.Remove(tmp.Name())
		lastErr = err
		if ctx.Err() != nil || !strings.HasPrefix(err.Error(), "MD5 mismatch") {
			break
		}
	}
	return 0, "", lastErr
}

// get downloads u into w (or returns the body if w is nil), up to limit bytes.
func (s *Store) get(ctx context.Context, u string, limit int64, w io.Writer) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "vpn-protector")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	r := io.LimitReader(resp.Body, limit+1)
	if w == nil {
		b, err := io.ReadAll(r)
		if int64(len(b)) > limit {
			return nil, errors.New("response too large")
		}
		return b, err
	}
	n, err := io.Copy(w, r)
	if err == nil && n > limit {
		err = errors.New("response too large")
	}
	return nil, err
}

// Lookup returns the prefixes of a country; ok is false without data for it.
func (s *Store) Lookup(cc string) (v4, v6 []netip.Prefix, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c := s.data[cc]
	if c == nil {
		return nil, nil, false
	}
	return c.V4, c.V6, true
}

// HasData reports whether any source is loaded.
func (s *Store) HasData() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.data) > 0
}

// Info returns a copy of the cache state.
func (s *Store) Info() Info {
	s.mu.RLock()
	defer s.mu.RUnlock()
	i := s.info
	i.Sources = append([]SourceInfo{}, s.info.Sources...)
	return i
}

func writeAtomic(p string, b []byte) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}
