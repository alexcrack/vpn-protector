// Package blocked reports what the kill switch drops (docs/PLAN.md §9): the
// firewall copies the headers of dropped VPN-only packets to an NFLOG
// group (rate-limited), and this package reads them, finds the sending
// socket's cgroup with sock_diag and aggregates reports per app or
// destination for the Blocked D-Bus signal.
package blocked

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

const (
	protoTCP = 6
	protoUDP = 17
)

// Flow is the 5-tuple of an outgoing packet (Src is local).
type Flow struct {
	Proto        uint8
	Src, Dst     netip.Addr
	SPort, DPort uint16
}

func (f Flow) String() string {
	return fmt.Sprintf("%d %s → %s", f.Proto, netip.AddrPortFrom(f.Src, f.SPort), netip.AddrPortFrom(f.Dst, f.DPort))
}

// HasPorts reports whether the flow identifies a socket (TCP or UDP).
func (f Flow) HasPorts() bool {
	return (f.Proto == protoTCP || f.Proto == protoUDP) && f.SPort != 0
}

// ParseFlow reads the IP header (and the ports of TCP/UDP) of a packet.
// ok is false when b is not an IPv4/IPv6 packet. Ports stay zero for
// other protocols and non-first fragments.
func ParseFlow(b []byte) (f Flow, ok bool) {
	if len(b) < 1 {
		return f, false
	}
	var l4 []byte
	switch b[0] >> 4 {
	case 4:
		ihl := int(b[0]&0x0f) * 4
		if len(b) < 20 || ihl < 20 {
			return f, false
		}
		f.Proto = b[9]
		f.Src = netip.AddrFrom4([4]byte(b[12:16]))
		f.Dst = netip.AddrFrom4([4]byte(b[16:20]))
		if binary.BigEndian.Uint16(b[6:8])&0x1fff == 0 && len(b) >= ihl {
			l4 = b[ihl:]
		}
	case 6:
		if len(b) < 40 {
			return f, false
		}
		f.Src = netip.AddrFrom16([16]byte(b[8:24]))
		f.Dst = netip.AddrFrom16([16]byte(b[24:40]))
		next, off := b[6], 40
	ext:
		for {
			switch next {
			case 0, 43, 60: // hop-by-hop, routing, destination options
				if len(b) < off+2 {
					break ext
				}
				next, off = b[off], off+(int(b[off+1])+1)*8
			case 44: // fragment
				if len(b) < off+8 || binary.BigEndian.Uint16(b[off+2:])&0xfff8 != 0 {
					f.Proto = b[off]
					return f, true
				}
				next, off = b[off], off+8
			default:
				break ext
			}
		}
		f.Proto = next
		if off <= len(b) {
			l4 = b[off:]
		}
	default:
		return f, false
	}
	if (f.Proto == protoTCP || f.Proto == protoUDP) && len(l4) >= 4 {
		f.SPort = binary.BigEndian.Uint16(l4[0:])
		f.DPort = binary.BigEndian.Uint16(l4[2:])
	}
	return f, true
}
