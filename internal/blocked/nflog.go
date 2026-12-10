package blocked

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// nfnetlink_log (linux/netfilter/nfnetlink_log.h).
const (
	nfulnlMsgPacket = 0
	nfulnlMsgConfig = 1

	nfulaCfgCmd  = 1
	nfulaCfgMode = 2
	nfulaPayload = 9

	nfulnlCfgCmdBind   = 1
	nfulnlCfgCmdUnbind = 2
	nfulnlCopyPacket   = 2
)

// SnapLen is how much of each packet is copied: IPv6 with a few extension
// headers plus the ports.
const SnapLen = 128

// NFLog receives packets logged to one NFLOG group.
type NFLog struct {
	c     *netlink.Conn
	group uint16
}

// ListenNFLog binds to group (only one listener per group and namespace).
func ListenNFLog(group uint16) (*NFLog, error) {
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil, fmt.Errorf("nfnetlink: %w", err)
	}
	l := &NFLog{c: c, group: group}
	_ = c.SetReadBuffer(1 << 20)
	if err := l.config(netlink.Attribute{Type: nfulaCfgCmd, Data: []byte{nfulnlCfgCmdBind}}); err != nil {
		c.Close()
		return nil, fmt.Errorf("binding NFLOG group %d: %w", group, err)
	}
	mode := make([]byte, 6)
	binary.BigEndian.PutUint32(mode, SnapLen)
	mode[4] = nfulnlCopyPacket
	if err := l.config(netlink.Attribute{Type: nfulaCfgMode, Data: mode}); err != nil {
		l.Close()
		return nil, fmt.Errorf("NFLOG copy mode: %w", err)
	}
	return l, nil
}

func (l *NFLog) config(attrs ...netlink.Attribute) error {
	ab, err := netlink.MarshalAttributes(attrs)
	if err != nil {
		return err
	}
	_, err = l.c.Execute(netlink.Message{
		Header: netlink.Header{
			Type:  netlink.HeaderType(unix.NFNL_SUBSYS_ULOG<<8 | nfulnlMsgConfig),
			Flags: netlink.Request | netlink.Acknowledge,
		},
		Data: append(nfgenmsg(l.group), ab...),
	})
	return err
}

func nfgenmsg(group uint16) []byte {
	b := []byte{unix.AF_UNSPEC, 0 /* NFNETLINK_V0 */, 0, 0}
	binary.BigEndian.PutUint16(b[2:], group)
	return b
}

// Run calls fn with each logged packet until ctx is done. lost is called
// when the kernel dropped messages (receive buffer full).
func (l *NFLog) Run(ctx context.Context, fn func(pkt []byte), lost func()) error {
	stop := context.AfterFunc(ctx, func() { _ = l.c.Close() })
	defer stop()
	for {
		msgs, err := l.c.Receive()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, unix.ENOBUFS) {
				if lost != nil {
					lost()
				}
				continue
			}
			return err
		}
		for _, m := range msgs {
			if p := packetOf(m); p != nil {
				fn(p)
			}
		}
	}
}

// packetOf returns the payload of an NFULNL_MSG_PACKET message.
func packetOf(m netlink.Message) []byte {
	if m.Header.Type != netlink.HeaderType(unix.NFNL_SUBSYS_ULOG<<8|nfulnlMsgPacket) || len(m.Data) < 4 {
		return nil
	}
	ad, err := netlink.NewAttributeDecoder(m.Data[4:])
	if err != nil {
		return nil
	}
	ad.ByteOrder = binary.BigEndian
	for ad.Next() {
		if ad.Type() == nfulaPayload {
			return ad.Bytes()
		}
	}
	return nil
}

// Close unbinds the group.
func (l *NFLog) Close() error {
	_ = l.config(netlink.Attribute{Type: nfulaCfgCmd, Data: []byte{nfulnlCfgCmdUnbind}})
	return l.c.Close()
}
