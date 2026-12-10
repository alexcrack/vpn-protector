package blocked

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func ipv4(proto byte, src, dst string, sport, dport uint16, fragOff uint16) []byte {
	b := make([]byte, 24)
	b[0] = 0x45
	b[9] = proto
	binary.BigEndian.PutUint16(b[6:], fragOff)
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	binary.BigEndian.PutUint16(b[20:], sport)
	binary.BigEndian.PutUint16(b[22:], dport)
	return b
}

func ipv6(next byte, ext []byte, src, dst string, sport, dport uint16) []byte {
	b := make([]byte, 40)
	b[0] = 0x60
	b[6] = next
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	copy(b[8:], s[:])
	copy(b[24:], d[:])
	b = append(b, ext...)
	return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(b, sport), dport)
}

func TestParseFlow(t *testing.T) {
	hopByHop := []byte{protoUDP, 0, 0, 0, 0, 0, 0, 0} // next=UDP, len 8
	fragFirst := []byte{protoTCP, 0, 0, 0, 0, 0, 0, 1}
	fragLater := []byte{protoTCP, 0, 0, 0x10, 0, 0, 0, 1}
	for _, tc := range []struct {
		name string
		pkt  []byte
		want Flow
		ok   bool
	}{
		{"tcp4", ipv4(protoTCP, "192.168.1.23", "203.0.113.7", 40000, 443, 0),
			Flow{protoTCP, netip.MustParseAddr("192.168.1.23"), netip.MustParseAddr("203.0.113.7"), 40000, 443}, true},
		{"udp4", ipv4(protoUDP, "10.0.0.2", "1.1.1.1", 5353, 53, 0x4000 /* DF */),
			Flow{protoUDP, netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("1.1.1.1"), 5353, 53}, true},
		{"icmp4", ipv4(1, "10.0.0.2", "1.1.1.1", 0x0800, 0, 0),
			Flow{1, netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("1.1.1.1"), 0, 0}, true},
		{"fragment4", ipv4(protoUDP, "10.0.0.2", "1.1.1.1", 1, 2, 10),
			Flow{protoUDP, netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("1.1.1.1"), 0, 0}, true},
		{"tcp6", ipv6(protoTCP, nil, "2001:db8::1", "2001:db8::2", 1234, 443),
			Flow{protoTCP, netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), 1234, 443}, true},
		{"udp6 hop-by-hop", ipv6(0, hopByHop, "2001:db8::1", "2001:db8::2", 1234, 53),
			Flow{protoUDP, netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), 1234, 53}, true},
		{"tcp6 first fragment", ipv6(44, fragFirst, "2001:db8::1", "2001:db8::2", 1234, 443),
			Flow{protoTCP, netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), 1234, 443}, true},
		{"tcp6 later fragment", ipv6(44, fragLater, "2001:db8::1", "2001:db8::2", 1234, 443),
			Flow{protoTCP, netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), 0, 0}, true},
		{"garbage", []byte{0x10, 1, 2}, Flow{}, false},
		{"short v4", []byte{0x45, 0, 0}, Flow{}, false},
	} {
		got, ok := ParseFlow(tc.pkt)
		if ok != tc.ok || got != tc.want {
			t.Errorf("%s: got %v %v, want %v %v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParseDiagReply(t *testing.T) {
	ne := binary.NativeEndian
	msg := make([]byte, unix.SizeofNlMsghdr+inetDiagMsgLen)
	ne.PutUint16(msg[4:], sockDiagByFamily)
	ne.PutUint32(msg[unix.SizeofNlMsghdr+64:], 1000) // uid
	// an unrelated attribute (INET_DIAG_SHUTDOWN, 1 byte, padded), then the cgroup id
	msg = append(msg, 5, 0, 8, 0, 0, 0, 0, 0)
	attr := make([]byte, 12)
	ne.PutUint16(attr[0:], 12)
	ne.PutUint16(attr[2:], inetDiagCgroupID)
	ne.PutUint64(attr[4:], 4242)
	msg = append(msg, attr...)
	ne.PutUint32(msg[0:], uint32(len(msg)))
	cg, uid, err := parseDiagReply(msg)
	if err != nil || cg != 4242 || uid != 1000 {
		t.Fatalf("got %d %d %v", cg, uid, err)
	}

	e := make([]byte, unix.SizeofNlMsghdr+4)
	ne.PutUint32(e[0:], uint32(len(e)))
	ne.PutUint16(e[4:], unix.NLMSG_ERROR)
	code := -int32(syscall.ENOENT)
	ne.PutUint32(e[unix.SizeofNlMsghdr:], uint32(code))
	if _, _, err := parseDiagReply(e); err != ErrNoSocket {
		t.Errorf("ENOENT: %v", err)
	}
}

func TestPacketOf(t *testing.T) {
	pkt := ipv4(protoTCP, "10.0.0.2", "1.1.1.1", 1, 443, 0)
	ab, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: 1, Data: []byte{0, 0x08, 0, 0}}, // NFULA_PACKET_HDR
		{Type: 10, Data: []byte("prefix\x00")},
		{Type: nfulaPayload, Data: pkt},
	})
	if err != nil {
		t.Fatal(err)
	}
	m := netlink.Message{Header: netlink.Header{Type: netlink.HeaderType(unix.NFNL_SUBSYS_ULOG << 8)}, Data: append(nfgenmsg(7801), ab...)}
	if got := packetOf(m); !slices.Equal(got, pkt) {
		t.Errorf("payload %x", got)
	}
	m.Header.Type++
	if packetOf(m) != nil {
		t.Error("config message is not a packet")
	}
}

func TestMonitor(t *testing.T) {
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	resolved := 0
	var emitted []Report
	m := &Monitor{
		Resolve: func(f Flow) Report {
			resolved++
			if f.DPort == 443 {
				return Report{Kind: KindApp, Name: "telegram-desktop", Rules: []RuleRef{{"app", "telegram-desktop"}}}
			}
			return Report{Kind: KindDestination, Name: "chatgpt.com", Addr: f.Dst.String()}
		},
		Emit: func(r Report) { emitted = append(emitted, r) },
	}
	m.init()
	m.now = func() time.Time { return now }

	tg := ipv4(protoTCP, "10.0.0.2", "149.154.167.50", 40000, 443, 0)
	gpt := ipv4(protoTCP, "10.0.0.2", "104.18.32.47", 40001, 80, 0)
	for range 3 {
		m.Packet(tg) // retransmits: resolved once
	}
	m.Packet(gpt)
	m.Flush()
	if resolved != 2 {
		t.Errorf("resolved %d times", resolved)
	}
	if len(emitted) != 2 || emitted[0].Name != "telegram-desktop" || emitted[0].Count != 3 ||
		!emitted[0].Since.Equal(now) || emitted[1].Count != 1 {
		t.Fatalf("emitted %+v", emitted)
	}
	// Nothing new: nothing emitted.
	emitted = nil
	m.Flush()
	if len(emitted) != 0 {
		t.Errorf("empty flush emitted %+v", emitted)
	}
	// Cache expires: resolved again.
	now = now.Add(flowCacheTTL + time.Second)
	m.Packet(tg)
	m.Flush()
	if resolved != 3 || len(emitted) != 1 || emitted[0].Count != 1 {
		t.Errorf("after expiry: resolved %d, emitted %+v", resolved, emitted)
	}
	// Logged once per LogEvery.
	if len(m.logged) != 2 || !m.logged["app\x00telegram-desktop"].Equal(now.Add(-flowCacheTTL-time.Second)) {
		t.Errorf("logged %v", m.logged)
	}
}
