package firewall

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"

	"github.com/google/nftables"
	"github.com/google/nftables/userdata"
	mdnetlink "github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"vpn-protector/internal/rules"
)

// elemChunk bounds the elements per netlink message (GeoIP sets can hold
// tens of thousands of ranges); all chunks still go into one transaction.
const elemChunk = 2048

// Firewall applies rulesets to the kernel and maintains the dynamic sets.
// It remembers dynamic contents so a rebuild (Apply) never loses them.
type Firewall struct {
	mu      sync.Mutex
	opts    []nftables.ConnOption
	conn    *nftables.Conn
	applied *ruleset
	// dyn: set name -> element key (string of bytes) -> key bytes.
	dyn map[string]map[string][]byte
}

// New opens an nftables connection; pass nftables.WithNetNSFd for another
// network namespace (integration tests).
func New(opts ...nftables.ConnOption) (*Firewall, error) {
	base := []nftables.ConnOption{nftables.AsLasting(), nftables.WithSockOptions(bigBuffers)}
	f := &Firewall{opts: append(base, opts...), dyn: map[string]map[string][]byte{}}
	if err := f.reopen(); err != nil {
		return nil, err
	}
	return f, nil
}

// Socket buffer limits for the nftables connection. A whole ruleset with
// GeoIP-sized sets is one transaction and must fit into a single sendmsg;
// the default send buffer (~200 KiB) fails with EMSGSIZE. Like nft(8), raise
// the limits with the *FORCE options (needs CAP_NET_ADMIN, which the daemon
// has anyway). These are upper bounds; memory is charged per message.
const (
	sendBufferBytes = 32 << 20
	recvBufferBytes = 8 << 20
)

func bigBuffers(c *mdnetlink.Conn) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	err = rc.Control(func(fd uintptr) {
		for _, o := range []struct{ force, plain, size int }{
			{unix.SO_SNDBUFFORCE, unix.SO_SNDBUF, sendBufferBytes},
			{unix.SO_RCVBUFFORCE, unix.SO_RCVBUF, recvBufferBytes},
		} {
			if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, o.force, o.size) != nil {
				// Without CAP_NET_ADMIN: best effort within net.core.[rw]mem_max.
				serr = errors.Join(serr, unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, o.plain, o.size))
			}
		}
	})
	if err != nil {
		return err
	}
	_ = serr // not fatal: small rulesets still fit
	return nil
}

// reopen replaces the connection. Used after a failed batch preparation:
// google/nftables has no way to discard queued messages, and they must never
// be sent with a later Flush.
func (f *Firewall) reopen() error {
	if f.conn != nil {
		_ = f.conn.CloseLasting()
	}
	conn, err := nftables.New(f.opts...)
	if err != nil {
		return fmt.Errorf("nftables: %w", err)
	}
	f.conn = conn
	return nil
}

// fail discards the queued batch and returns err.
func (f *Firewall) fail(err error) error {
	return errors.Join(err, f.reopen())
}

// Apply atomically replaces the whole table with the ruleset for spec and
// re-adds the dynamic set contents. Packets never see a half-built table.
func (f *Firewall) Apply(spec Spec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	rs := build(spec)

	// "add table; delete table; add table" in one transaction: works whether
	// or not the table exists (e.g. left over after a crash).
	f.conn.AddTable(rs.Table)
	f.conn.DelTable(rs.Table)
	f.conn.AddTable(rs.Table)
	for _, sd := range rs.Sets {
		if err := f.conn.AddSet(sd.Set, nil); err != nil {
			return f.fail(fmt.Errorf("add set %s: %w", sd.Set.Name, err))
		}
		elems := sd.Elems
		for _, k := range f.dyn[sd.Set.Name] {
			elems = append(elems, nftables.SetElement{Key: k})
		}
		if err := f.addElems(sd.Set, elems); err != nil {
			return f.fail(err)
		}
	}
	for _, cd := range rs.Chains {
		f.conn.AddChain(cd.Chain)
	}
	for _, cd := range rs.Chains {
		for _, r := range cd.Rules {
			f.conn.AddRule(&nftables.Rule{
				Table:    rs.Table,
				Chain:    cd.Chain,
				Exprs:    r.Exprs,
				UserData: userdata.AppendString(nil, userdata.TypeComment, r.Text),
			})
		}
	}
	if err := f.conn.Flush(); err != nil {
		// The previous ruleset (if any) is still in place: transactions are atomic.
		return fmt.Errorf("apply nftables ruleset: %w", err)
	}
	f.applied = rs
	return nil
}

func (f *Firewall) addElems(s *nftables.Set, elems []nftables.SetElement) error {
	for len(elems) > 0 {
		n := min(len(elems), elemChunk)
		// Interval sets: never split a start/end pair across messages.
		if n < len(elems) && elems[n].IntervalEnd {
			n++
		}
		if err := f.conn.SetAddElements(s, elems[:n]); err != nil {
			return fmt.Errorf("set %s: %w", s.Name, err)
		}
		elems = elems[n:]
	}
	return nil
}

// Close deletes the table. The Firewall must not be used afterwards.
func (f *Firewall) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	t := &nftables.Table{Family: nftables.TableFamilyINet, Name: TableName}
	f.conn.AddTable(t)
	f.conn.DelTable(t)
	err := f.conn.Flush()
	f.applied = nil
	return errors.Join(err, f.conn.CloseLasting())
}

// AddAddrs adds DNS-learned destination addresses for verdict Direct or VPN.
func (f *Firewall) AddAddrs(v rules.Verdict, addrs []netip.Addr) error {
	return f.updateAddrs(v, addrs, true)
}

// DelAddrs removes previously added addresses (unknown ones are ignored).
func (f *Firewall) DelAddrs(v rules.Verdict, addrs []netip.Addr) error {
	return f.updateAddrs(v, addrs, false)
}

func (f *Firewall) updateAddrs(v rules.Verdict, addrs []netip.Addr, add bool) error {
	byset := map[string][][]byte{}
	for _, a := range addrs {
		a = a.Unmap()
		name, err := dstSet(v, a)
		if err != nil {
			return err
		}
		byset[name] = append(byset[name], a.AsSlice())
	}
	return f.updateDyn(byset, add)
}

// AddCgroups adds cgroup v2 ids (inode numbers) of app cgroups.
func (f *Firewall) AddCgroups(v rules.Verdict, ids []uint64) error {
	return f.updateCgroups(v, ids, true)
}

// DelCgroups removes cgroup ids (unknown ones are ignored).
func (f *Firewall) DelCgroups(v rules.Verdict, ids []uint64) error {
	return f.updateCgroups(v, ids, false)
}

func (f *Firewall) updateCgroups(v rules.Verdict, ids []uint64, add bool) error {
	name := SetCgDirect
	switch v {
	case rules.VPN:
		name = SetCgVPN
	case rules.Direct:
	default:
		return fmt.Errorf("invalid verdict %v", v)
	}
	keys := make([][]byte, 0, len(ids))
	for _, id := range ids {
		keys = append(keys, cgroupKey(id))
	}
	return f.updateDyn(map[string][][]byte{name: keys}, add)
}

// updateDyn applies element changes in one transaction and records them.
// Already present (add) or absent (delete) elements are skipped, so the
// kernel never sees a failing delete.
func (f *Firewall) updateDyn(byset map[string][][]byte, add bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	type change struct {
		set  string
		keys [][]byte
	}
	var changes []change
	for name, keys := range byset {
		cur := f.dyn[name]
		var todo [][]byte
		seen := map[string]bool{}
		for _, k := range keys {
			ks := string(k)
			_, present := cur[ks]
			if present == add || seen[ks] {
				continue
			}
			seen[ks] = true
			todo = append(todo, k)
		}
		if len(todo) > 0 {
			changes = append(changes, change{name, todo})
		}
	}
	if len(changes) == 0 {
		return nil
	}

	if f.applied != nil {
		for _, c := range changes {
			s := f.applied.set(c.set)
			elems := make([]nftables.SetElement, len(c.keys))
			for i, k := range c.keys {
				elems[i] = nftables.SetElement{Key: k}
			}
			var err error
			if add {
				err = f.addElems(s, elems)
			} else {
				err = f.conn.SetDeleteElements(s, elems)
			}
			if err != nil {
				return f.fail(err)
			}
		}
		if err := f.conn.Flush(); err != nil {
			return fmt.Errorf("update sets: %w", err)
		}
	}
	for _, c := range changes {
		if f.dyn[c.set] == nil {
			f.dyn[c.set] = map[string][]byte{}
		}
		for _, k := range c.keys {
			if add {
				f.dyn[c.set][string(k)] = k
			} else {
				delete(f.dyn[c.set], string(k))
			}
		}
	}
	return nil
}

func dstSet(v rules.Verdict, a netip.Addr) (string, error) {
	switch {
	case v == rules.Direct && a.Is4():
		return SetDstDirect4, nil
	case v == rules.Direct && a.Is6():
		return SetDstDirect6, nil
	case v == rules.VPN && a.Is4():
		return SetDstVPN4, nil
	case v == rules.VPN && a.Is6():
		return SetDstVPN6, nil
	}
	return "", fmt.Errorf("invalid verdict %v or address %v", v, a)
}

// cgroupKey: the kernel compares cgroup ids as host-endian u64.
func cgroupKey(id uint64) []byte {
	b := make([]byte, 8)
	binary.NativeEndian.PutUint64(b, id)
	return b
}
