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

func TestHasServer(t *testing.T) {
	srv := netip.MustParseAddrPort("192.0.0.8:5300")
	servers := []Server{{30, 2, []byte{192, 0, 0, 8}, 5300, ""}, {25, 2, []byte{1, 1, 1, 1}, 0, ""}}
	if !HasServer(servers, 30, srv) {
		t.Fatal("link server not recognized")
	}
	if HasServer(servers, 25, srv) || HasServer(servers, 30, netip.MustParseAddrPort("192.0.0.8:53")) {
		t.Fatal("other links/ports must not match")
	}
}

// TestLiveReadOnly decodes the real resolved state (no changes are made).
func TestLiveReadOnly(t *testing.T) {
	c, err := dbus.ConnectSystemBus()
	if err != nil {
		t.Skipf("no system bus: %v", err)
	}
	defer c.Close()
	m := New(5300, slog.New(slog.NewTextHandler(io.Discard, nil)))
	m.conn = c
	ctx := context.Background()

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
		mask, err := m.scopes(ctx, c, int32(i.Index))
		if err != nil {
			t.Fatalf("%s: ScopesMask: %v", i.Name, err)
		}
		decoded++
		stripped, changed := StripCatchAll(ds)
		t.Logf("%s: scopes %#x domains %v -> guard would set %v (change: %v)", i.Name, mask, fmtDomains(ds), fmtDomains(stripped), changed)
	}
	if decoded == 0 {
		t.Skip("systemd-resolved not available")
	}
}
