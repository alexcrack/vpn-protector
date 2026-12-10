package blocked

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const fileidKernfs = 0xfe // FILEID_KERNFS: a cgroup2 file handle is its id

// CgroupPaths resolves cgroup ids to paths below the cgroup2 mount (needs
// CAP_DAC_READ_SEARCH for open_by_handle_at), with a short cache.
type CgroupPaths struct {
	Root string // cgroup2 mount, "/sys/fs/cgroup"

	mu    sync.Mutex
	cache map[uint64]cachedPath
}

type cachedPath struct {
	path string
	at   time.Time
}

const pathCacheTTL = time.Minute

// Path returns the cgroup path of id, e.g. "/user.slice/…/app-x.scope".
func (c *CgroupPaths) Path(id uint64) (string, error) {
	now := time.Now()
	c.mu.Lock()
	if e, ok := c.cache[id]; ok && now.Sub(e.at) < pathCacheTTL {
		c.mu.Unlock()
		return e.path, nil
	}
	c.mu.Unlock()

	mfd, err := unix.Open(c.Root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer unix.Close(mfd)
	h := make([]byte, 8)
	binary.NativeEndian.PutUint64(h, id)
	fd, err := unix.OpenByHandleAt(mfd, unix.NewFileHandle(fileidKernfs, h), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC)
	if err != nil {
		return "", fmt.Errorf("cgroup %d: %w", id, err)
	}
	defer unix.Close(fd)
	target, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil {
		return "", err
	}
	p, ok := strings.CutPrefix(target, strings.TrimSuffix(c.Root, "/"))
	if !ok {
		return "", fmt.Errorf("cgroup %d resolved outside %s: %s", id, c.Root, target)
	}
	if p == "" {
		p = "/"
	}
	c.mu.Lock()
	if c.cache == nil || len(c.cache) > 1024 {
		c.cache = map[uint64]cachedPath{}
	}
	c.cache[id] = cachedPath{p, now}
	c.mu.Unlock()
	return p, nil
}
