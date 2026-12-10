package appwatch

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// Proc connector constants (linux/connector.h, linux/cn_proc.h).
const (
	cnIdxProc         = 1
	cnValProc         = 1
	procCnMcastListen = 1
	procCnMcastIgnore = 2

	procEventExec = 0x00000002
	procEventComm = 0x00000200

	cnMsgLen   = 20 // struct cn_msg header
	nlHdrLen   = unix.SizeofNlMsghdr
	evHdrLen   = 16 // what, cpu, timestamp_ns
	commLenRaw = 16
)

// Event is a process start or rename.
type Event struct {
	PID  int // thread group id
	Comm bool
}

// Connector receives process events from the kernel (needs CAP_NET_ADMIN).
type Connector struct {
	fd int
	f  *os.File // fd registered with Go's netpoller
}

// ListenConnector subscribes to exec and comm events.
func ListenConnector() (*Connector, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_CONNECTOR)
	if err != nil {
		return nil, fmt.Errorf("proc connector socket: %w", err)
	}
	c := &Connector{fd: fd}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: cnIdxProc}); err != nil {
		c.Close()
		return nil, fmt.Errorf("proc connector bind: %w", err)
	}
	// Bursts (a build forking thousands of compilers) must not overflow.
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 8<<20); err != nil {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 8<<20)
	}
	if err := c.control(procCnMcastListen); err != nil {
		c.Close()
		return nil, err
	}
	// Non-blocking fd in the netpoller: no thread parked in recvfrom, and
	// deadlines/Close interrupt a pending read.
	c.f = os.NewFile(uintptr(fd), "proc-connector")
	return c, nil
}

// control sends PROC_CN_MCAST_LISTEN/IGNORE. The event mask (kernel ≥ 6.6;
// older kernels read only the first 4 bytes) limits traffic to exec+comm.
func (c *Connector) control(op uint32) error {
	payload := make([]byte, 8)
	binary.NativeEndian.PutUint32(payload[0:], op)
	binary.NativeEndian.PutUint32(payload[4:], procEventExec|procEventComm)
	msg := make([]byte, nlHdrLen+cnMsgLen+len(payload))
	binary.NativeEndian.PutUint32(msg[0:], uint32(len(msg)))       // nlmsg_len
	binary.NativeEndian.PutUint16(msg[4:], unix.NLMSG_DONE)        // nlmsg_type
	binary.NativeEndian.PutUint32(msg[12:], uint32(unix.Getpid())) // nlmsg_pid
	cn := msg[nlHdrLen:]
	binary.NativeEndian.PutUint32(cn[0:], cnIdxProc)
	binary.NativeEndian.PutUint32(cn[4:], cnValProc)
	binary.NativeEndian.PutUint16(cn[16:], uint16(len(payload)))
	copy(cn[cnMsgLen:], payload)
	if err := unix.Sendto(c.fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fmt.Errorf("proc connector subscribe: %w", err)
	}
	return nil
}

func (c *Connector) Close() error {
	if c.fd < 0 {
		return nil
	}
	_ = c.control(procCnMcastIgnore)
	var err error
	if c.f != nil {
		err = c.f.Close()
	} else {
		err = unix.Close(c.fd)
	}
	c.fd = -1
	return err
}

// ErrOverflow reports lost events (receive buffer overrun): rescan /proc.
var ErrOverflow = errors.New("proc connector: events lost")

// Run delivers events until ctx is done. Lost events are reported by
// calling lost (the caller rescans).
func (c *Connector) Run(ctx context.Context, ev func(Event), lost func()) error {
	rc, err := c.f.SyscallConn()
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.f.SetReadDeadline(time.Now()) })
	defer stop()
	buf := make([]byte, 64*1024)
	for ctx.Err() == nil {
		var n int
		var rerr error
		err := rc.Read(func(fd uintptr) bool {
			n, _, rerr = unix.Recvfrom(int(fd), buf, 0)
			return rerr != unix.EAGAIN
		})
		if err == nil {
			err = rerr
		}
		switch {
		case err == nil:
		case errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, os.ErrClosed):
			return nil
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.ENOBUFS):
			lost()
			continue
		default:
			return fmt.Errorf("proc connector: %w", err)
		}
		parseMessages(buf[:n], ev)
	}
	return nil
}

// parseMessages decodes netlink messages carrying cn_msg/proc_event.
func parseMessages(b []byte, ev func(Event)) {
	for len(b) >= nlHdrLen {
		l := int(binary.NativeEndian.Uint32(b[0:]))
		if l < nlHdrLen || l > len(b) {
			return
		}
		m := b[nlHdrLen:l]
		b = b[min(nlAlign(l), len(b)):]
		if len(m) < cnMsgLen+evHdrLen {
			continue
		}
		if binary.NativeEndian.Uint32(m[0:]) != cnIdxProc || binary.NativeEndian.Uint32(m[4:]) != cnValProc {
			continue
		}
		pe := m[cnMsgLen:]
		what := binary.NativeEndian.Uint32(pe[0:])
		data := pe[evHdrLen:]
		switch what {
		case procEventExec:
			if len(data) >= 8 {
				ev(Event{PID: int(int32(binary.NativeEndian.Uint32(data[4:])))})
			}
		case procEventComm:
			if len(data) >= 8+commLenRaw {
				ev(Event{PID: int(int32(binary.NativeEndian.Uint32(data[4:]))), Comm: true})
			}
		}
	}
}

func nlAlign(n int) int { return (n + unix.NLMSG_ALIGNTO - 1) &^ (unix.NLMSG_ALIGNTO - 1) }
