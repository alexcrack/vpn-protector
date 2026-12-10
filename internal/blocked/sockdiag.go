package blocked

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	sockDiagByFamily = 20 // SOCK_DIAG_BY_FAMILY
	inetDiagCgroupID = 21 // INET_DIAG_CGROUP_ID
	inetDiagMsgLen   = 72 // struct inet_diag_msg
	inetDiagReqLen   = 56 // struct inet_diag_req_v2
)

// ErrNoSocket: no socket matches the flow (it was closed meanwhile).
var ErrNoSocket = errors.New("no such socket")

// SocketCgroup finds the socket that sent f and returns the id of the
// cgroup it was created in (the one `socket cgroupv2` matches) and its
// owner's uid.
func SocketCgroup(f Flow) (cgroup uint64, uid uint32, err error) {
	if !f.HasPorts() {
		return 0, 0, ErrNoSocket
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return 0, 0, err
	}
	defer unix.Close(fd)
	cg, uid, err := lookupOne(fd, f, false)
	if errors.Is(err, ErrNoSocket) && f.Proto == protoUDP {
		// udp_dump_one swaps source and destination ("for historical
		// reasons"); depending on the kernel either orientation works.
		cg, uid, err = lookupOne(fd, f, true)
	}
	return cg, uid, err
}

func lookupOne(fd int, f Flow, swap bool) (uint64, uint32, error) {
	ne := binary.NativeEndian
	msg := make([]byte, unix.SizeofNlMsghdr+inetDiagReqLen)
	ne.PutUint32(msg[0:], uint32(len(msg)))
	ne.PutUint16(msg[4:], sockDiagByFamily)
	ne.PutUint16(msg[6:], unix.NLM_F_REQUEST)
	ne.PutUint32(msg[8:], 1)
	r := msg[unix.SizeofNlMsghdr:]
	src, dst, sport, dport := f.Src, f.Dst, f.SPort, f.DPort
	if swap {
		src, dst, sport, dport = dst, src, dport, sport
	}
	r[0] = unix.AF_INET6
	if src.Unmap().Is4() {
		r[0] = unix.AF_INET
	}
	r[1] = f.Proto
	ne.PutUint32(r[4:], 0xffffffff) // all states
	binary.BigEndian.PutUint16(r[8:], sport)
	binary.BigEndian.PutUint16(r[10:], dport)
	putAddr(r[12:28], src.Unmap().AsSlice())
	putAddr(r[28:44], dst.Unmap().AsSlice())
	ne.PutUint32(r[48:], 0xffffffff) // INET_DIAG_NOCOOKIE
	ne.PutUint32(r[52:], 0xffffffff)
	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return 0, 0, err
	}
	buf := make([]byte, 8192)
	n, _, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		return 0, 0, err
	}
	return parseDiagReply(buf[:n])
}

func putAddr(dst, ip []byte) { copy(dst, ip) }

// parseDiagReply reads the cgroup id and uid from a sock_diag reply.
func parseDiagReply(b []byte) (uint64, uint32, error) {
	ne := binary.NativeEndian
	if len(b) < unix.SizeofNlMsghdr {
		return 0, 0, fmt.Errorf("short sock_diag reply")
	}
	l := min(int(ne.Uint32(b[0:])), len(b))
	switch ne.Uint16(b[4:]) {
	case unix.NLMSG_ERROR:
		if len(b) >= unix.SizeofNlMsghdr+4 {
			code := -int32(ne.Uint32(b[unix.SizeofNlMsghdr:]))
			if code == int32(syscall.ENOENT) {
				return 0, 0, ErrNoSocket
			}
			return 0, 0, fmt.Errorf("sock_diag: %w", syscall.Errno(code))
		}
		return 0, 0, fmt.Errorf("short sock_diag error")
	case sockDiagByFamily:
	default:
		return 0, 0, fmt.Errorf("unexpected sock_diag reply type %d", ne.Uint16(b[4:]))
	}
	m := b[unix.SizeofNlMsghdr:l]
	if len(m) < inetDiagMsgLen {
		return 0, 0, fmt.Errorf("short inet_diag_msg")
	}
	uid := ne.Uint32(m[64:])
	for a := m[inetDiagMsgLen:]; len(a) >= 4; {
		alen := int(ne.Uint16(a[0:]))
		if alen < 4 || alen > len(a) {
			break
		}
		if ne.Uint16(a[2:])&0x3fff == inetDiagCgroupID && alen >= 12 {
			return ne.Uint64(a[4:]), uid, nil
		}
		next := (alen + 3) &^ 3
		if next > len(a) {
			break
		}
		a = a[next:]
	}
	return 0, uid, fmt.Errorf("sock_diag reply without cgroup id (kernel without cgroup socket data?)")
}
