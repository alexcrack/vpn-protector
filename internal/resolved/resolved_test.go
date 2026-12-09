package resolved

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/godbus/dbus/v5"
)

func TestDropIn(t *testing.T) {
	got := DropIn(netip.MustParseAddrPort("127.0.0.1:5300"))
	want := "# Managed by vpn-protectord; removed when it stops.\n[Resolve]\nDNS=127.0.0.1:5300\nDomains=~.\n"
	if got != want {
		t.Fatalf("drop-in:\n%s", got)
	}
}

func TestStripCatchAll(t *testing.T) {
	in := []Domain{{"corp.example", false}, {".", true}, {"internal", true}}
	out, changed := StripCatchAll(in)
	if !changed || !slices.Equal(out, []Domain{{"corp.example", false}, {"internal", true}}) {
		t.Fatalf("got %v %v", out, changed)
	}
	if len(in) != 3 {
		t.Fatal("input modified")
	}
	if _, changed := StripCatchAll([]Domain{{".", false}, {"x", true}}); changed {
		t.Fatal("a search domain '.' is not the route-only catch-all")
	}
	if out, changed := StripCatchAll(nil); changed || len(out) != 0 {
		t.Fatal("nil input")
	}
}

// TestLiveReadOnly decodes the real resolved state (no changes are made).
func TestLiveReadOnly(t *testing.T) {
	c, err := dbus.ConnectSystemBus()
	if err != nil {
		t.Skipf("no system bus: %v", err)
	}
	defer c.Close()
	m := New(netip.MustParseAddrPort("127.0.0.1:5300"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	m.conn = c
	ctx := context.Background()

	uses, err := m.usesProxyLocked(ctx)
	if err != nil {
		t.Skipf("systemd-resolved not available: %v", err)
	}
	t.Logf("resolved uses proxy: %v", uses)

	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	decoded := 0
	for _, i := range ifs {
		ds, err := m.linkDomains(ctx, c, int32(i.Index))
		if err != nil {
			continue
		}
		decoded++
		if len(ds) > 0 {
			stripped, changed := StripCatchAll(ds)
			t.Logf("%s: domains %v -> guard would set %v (change: %v)", i.Name, fmtDomains(ds), fmtDomains(stripped), changed)
		}
	}
	if decoded == 0 {
		t.Fatal("no link could be decoded")
	}
}
