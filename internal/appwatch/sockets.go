package appwatch

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	sockDestroy = 21 // SOCK_DESTROY
	tcpListen   = 10 // TCP_LISTEN
)

// DestroySockets closes the TCP and UDP sockets with the given inodes
// (like `ss -K`), so an app that just became VPN-only reconnects through
// the VPN instead of keeping connections that were established outside
// it. Listening TCP sockets and loopback UDP sockets are kept: closing them
// would break the app's local servers without any leak to prevent.
func DestroySockets(inodes map[uint32]bool) (int, error) {
	if len(inodes) == 0 {
		return 0, nil
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)

	closed := 0
	var errs []error
	for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
		tcp, err := netlink.SocketDiagTCP(fam)
		if err != nil && !errors.Is(err, netlink.ErrDumpInterrupted) {
			errs = append(errs, fmt.Errorf("listing TCP sockets: %w", err))
		}
		for _, s := range tcp {
			if inodes[s.INode] && s.State != tcpListen {
				if err := destroy(fd, fam, unix.IPPROTO_TCP, s.ID); err == nil {
					closed++
				} else if !errors.Is(err, syscall.ENOENT) {
					errs = append(errs, err)
				}
			}
		}
		udp, err := netlink.SocketDiagUDP(fam)
		if err != nil && !errors.Is(err, netlink.ErrDumpInterrupted) {
			errs = append(errs, fmt.Errorf("listing UDP sockets: %w", err))
		}
		for _, s := range udp {
			if inodes[s.INode] && !s.ID.Source.IsLoopback() {
				if err := destroy(fd, fam, unix.IPPROTO_UDP, s.ID); err == nil {
					closed++
				} else if !errors.Is(err, syscall.ENOENT) {
					errs = append(errs, err)
				}
			}
		}
	}
	return closed, errors.Join(errs...)
}

// destroy sends SOCK_DESTROY for one socket and waits for the ack.
func destroy(fd int, family, proto uint8, id netlink.SocketID) error {
	const reqLen = 56 // struct inet_diag_req_v2
	msg := make([]byte, unix.SizeofNlMsghdr+reqLen)
	ne := binary.NativeEndian
	ne.PutUint32(msg[0:], uint32(len(msg)))
	ne.PutUint16(msg[4:], sockDestroy)
	ne.PutUint16(msg[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	ne.PutUint32(msg[8:], 1)
	r := msg[unix.SizeofNlMsghdr:]
	r[0], r[1] = family, proto
	ne.PutUint32(r[4:], 0xffffffff) // all states
	binary.BigEndian.PutUint16(r[8:], id.SourcePort)
	binary.BigEndian.PutUint16(r[10:], id.DestinationPort)
	putAddr(r[12:28], id.Source)
	putAddr(r[28:44], id.Destination)
	ne.PutUint32(r[44:], id.Interface)
	ne.PutUint32(r[48:], id.Cookie[0])
	ne.PutUint32(r[52:], id.Cookie[1])
	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	n, _, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		return err
	}
	if n >= unix.SizeofNlMsghdr+4 && ne.Uint16(buf[4:]) == unix.NLMSG_ERROR {
		if code := int32(ne.Uint32(buf[unix.SizeofNlMsghdr:])); code != 0 {
			return fmt.Errorf("SOCK_DESTROY: %w", syscall.Errno(-code))
		}
	}
	return nil
}

func putAddr(dst []byte, ip []byte) {
	if v4 := netIPTo4(ip); v4 != nil {
		copy(dst, v4)
		return
	}
	copy(dst, ip)
}

func netIPTo4(ip []byte) []byte {
	switch len(ip) {
	case 4:
		return ip
	case 16:
		for _, b := range ip[:10] {
			if b != 0 {
				return nil
			}
		}
		if ip[10] == 0xff && ip[11] == 0xff {
			return ip[12:]
		}
	}
	return nil
}
