// Package geoip maps countries to address ranges using the RIR "delegated
// extended" statistics files (docs/PLAN.md §7): download with MD5
// verification, a local cache that survives failed refreshes, parsing and
// aggregation.
package geoip

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Country holds the prefixes delegated to one country.
type Country struct {
	V4, V6 []netip.Prefix
}

// Data maps ISO 3166-1 alpha-2 codes (upper case) to their prefixes.
type Data map[string]*Country

func (d Data) country(cc string) *Country {
	c := d[cc]
	if c == nil {
		c = &Country{}
		d[cc] = c
	}
	return c
}

// Parse reads one delegated stats file into d and returns the number of
// address records used. Lines look like
//
//	ripencc|BY|ipv4|178.120.0.0|65536|20090316|allocated|<opaque-id>
//
// Only allocated/assigned IPv4/IPv6 records with a country code count;
// headers, summaries, ASNs and available/reserved space are skipped.
func Parse(r io.Reader, d Data) (int, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	n, bad, header := 0, 0, false
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.Split(line, "|")
		if !header {
			// Version line: "2|ripencc|serial|records|start|end|utc".
			if _, err := strconv.ParseFloat(f[0], 64); err != nil || len(f) < 6 {
				return 0, errors.New("not an RIR delegated statistics file (no version line)")
			}
			header = true
			continue
		}
		if len(f) < 7 || f[1] == "*" || (f[2] != "ipv4" && f[2] != "ipv6") {
			continue // summary, asn, malformed tail
		}
		if f[6] != "allocated" && f[6] != "assigned" {
			continue
		}
		cc := f[1]
		if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
			bad++
			continue
		}
		start, err := netip.ParseAddr(f[3])
		value, err2 := strconv.ParseUint(f[4], 10, 64)
		if err != nil || err2 != nil || value == 0 {
			bad++
			continue
		}
		c := d.country(cc)
		switch {
		case f[2] == "ipv4" && start.Is4():
			ps, ok := RangeToPrefixes(start, value)
			if !ok {
				bad++
				continue
			}
			c.V4 = append(c.V4, ps...)
		case f[2] == "ipv6" && start.Is6() && !start.Is4In6() && value <= 128:
			p, err := start.Prefix(int(value))
			if err != nil {
				bad++
				continue
			}
			c.V6 = append(c.V6, p)
		default:
			bad++
			continue
		}
		n++
	}
	if err := sc.Err(); err != nil {
		return n, err
	}
	if !header {
		return 0, errors.New("empty statistics file")
	}
	if n == 0 {
		return 0, fmt.Errorf("no usable records (%d malformed)", bad)
	}
	return n, nil
}

func v4u(a netip.Addr) uint32 { b := a.As4(); return binary.BigEndian.Uint32(b[:]) }

func u4(x uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], x)
	return netip.AddrFrom4(b)
}

// RangeToPrefixes converts count IPv4 addresses starting at start into the
// minimal list of CIDR prefixes. ok is false if the range overflows.
func RangeToPrefixes(start netip.Addr, count uint64) ([]netip.Prefix, bool) {
	lo := uint64(v4u(start))
	if count == 0 || lo+count > 1<<32 {
		return nil, false
	}
	var out []netip.Prefix
	for count > 0 {
		// Largest block aligned at lo that fits in count.
		size := uint64(1) << 32
		if lo != 0 {
			size = uint64(1) << bits.TrailingZeros64(lo)
		}
		for size > count {
			size >>= 1
		}
		out = append(out, netip.PrefixFrom(u4(uint32(lo)), 32-bits.TrailingZeros64(size)))
		lo += size
		count -= size
	}
	return out, true
}

// Compact sorts and aggregates each country's prefixes: IPv4 ranges are
// merged and re-split minimally, contained IPv6 prefixes are dropped.
func (d Data) Compact() {
	for _, c := range d {
		c.V4 = aggregate4(c.V4)
		c.V6 = dedupe6(c.V6)
	}
}

func aggregate4(ps []netip.Prefix) []netip.Prefix {
	type rng struct{ lo, hi uint64 } // [lo, hi)
	rs := make([]rng, 0, len(ps))
	for _, p := range ps {
		lo := uint64(v4u(p.Masked().Addr()))
		rs = append(rs, rng{lo, lo + 1<<(32-p.Bits())})
	}
	slices.SortFunc(rs, func(a, b rng) int { return cmpU(a.lo, b.lo) })
	var out []netip.Prefix
	for i := 0; i < len(rs); {
		cur := rs[i]
		for i++; i < len(rs) && rs[i].lo <= cur.hi; i++ {
			cur.hi = max(cur.hi, rs[i].hi)
		}
		p, _ := RangeToPrefixes(u4(uint32(cur.lo)), cur.hi-cur.lo)
		out = append(out, p...)
	}
	return out
}

func dedupe6(ps []netip.Prefix) []netip.Prefix {
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	out := ps[:0]
	for _, p := range ps {
		if n := len(out); n > 0 && out[n-1].Overlaps(p) && out[n-1].Bits() <= p.Bits() {
			continue
		}
		out = append(out, p)
	}
	return out
}

func cmpU(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
