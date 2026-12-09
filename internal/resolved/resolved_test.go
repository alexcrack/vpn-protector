package resolved

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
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

func TestResetDropIn(t *testing.T) {
	if got := ResetDropIn(nil); got != "# vpn-protectord: restoring global domains\n[Resolve]\nDomains=\n" {
		t.Fatalf("empty: %q", got)
	}
	got := ResetDropIn([]Domain{{"corp.example", false}, {"internal", true}})
	if !strings.HasSuffix(got, "Domains=\nDomains=corp.example ~internal\n") {
		t.Fatalf("with originals: %q", got)
	}
	ds := WithoutOurDomain([]Domain{{"a", false}, {".", true}, {".", true}})
	if !slices.Equal(ds, []Domain{{"a", false}, {".", true}}) {
		t.Fatalf("WithoutOurDomain: %v", ds)
	}
}

func TestHasServer(t *testing.T) {
	listen := netip.MustParseAddrPort("127.0.0.1:5300")
	// As seen on the dev machine: global proxy reported with ifindex 1.
	servers := []Server{{1, 2, []byte{127, 0, 0, 1}, 5300, ""}, {25, 2, []byte{1, 1, 1, 1}, 0, ""}}
	if !HasServer(servers, listen) {
		t.Fatal("proxy reported with ifindex 1 not recognized")
	}
	if HasServer(servers[1:], listen) || HasServer([]Server{{0, 2, []byte{127, 0, 0, 1}, 53, ""}}, listen) {
		t.Fatal("other servers/ports must not match")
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
	g, err := m.globalDomains(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("global domains: %v", fmtDomains(g))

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
