package appwatch

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"vpn-protector/internal/rules"
)

// ChildPrefix names our child cgroups: <unit or process cgroup>/vpnprot-vpn.
const ChildPrefix = "vpnprot-"

// ChildName returns the child cgroup name for a verdict.
func ChildName(v rules.Verdict) string { return ChildPrefix + v.String() }

// IsChild reports whether a cgroup name is one of ours. Exact names only:
// other cgroups may well start with "vpnprot-".
func IsChild(name string) bool { return verdictOfChild(name) != rules.None }

// verdictOfChild parses a child cgroup name.
func verdictOfChild(name string) rules.Verdict {
	switch name {
	case ChildName(rules.Direct):
		return rules.Direct
	case ChildName(rules.VPN):
		return rules.VPN
	}
	return rules.None
}

// CgroupFS performs cgroup v2 operations under Root ("/sys/fs/cgroup").
type CgroupFS struct{ Root string }

func (c CgroupFS) abs(p string) string { return filepath.Join(c.Root, p) }

// ID returns the cgroup id (the directory's inode number), as matched by
// nftables `socket cgroupv2`.
func (c CgroupFS) ID(p string) (uint64, error) {
	st, err := os.Stat(c.abs(p))
	if err != nil {
		return 0, err
	}
	return st.Sys().(*syscall.Stat_t).Ino, nil
}

// Ensure creates the cgroup if needed. No controllers are enabled: the
// child is only a label, it imposes no limits. It gets the parent's owner
// (like systemd delegation), so the user's systemd instance can still
// manage and remove it with the app's unit.
func (c CgroupFS) Ensure(p string) error {
	dir := c.abs(p)
	err := os.Mkdir(dir, 0o755)
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	st, err := os.Stat(filepath.Dir(dir))
	if err != nil {
		return err
	}
	sys := st.Sys().(*syscall.Stat_t)
	if sys.Uid == 0 && sys.Gid == 0 {
		return nil
	}
	for _, f := range []string{"", "cgroup.procs", "cgroup.threads", "cgroup.subtree_control"} {
		if err := os.Lchown(filepath.Join(dir, f), int(sys.Uid), int(sys.Gid)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Move puts a process (all its threads) into cgroup p.
func (c CgroupFS) Move(pid int, p string) error {
	err := os.WriteFile(filepath.Join(c.abs(p), "cgroup.procs"), []byte(strconv.Itoa(pid)), 0)
	if errors.Is(err, syscall.ESRCH) {
		return nil // exited meanwhile
	}
	return err
}

// Procs lists the processes directly in cgroup p.
func (c CgroupFS) Procs(p string) ([]int, error) {
	f, err := os.Open(filepath.Join(c.abs(p), "cgroup.procs"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []int
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if pid, err := strconv.Atoi(sc.Text()); err == nil {
			out = append(out, pid)
		}
	}
	return out, sc.Err()
}

// Populated reports whether the cgroup (or a descendant) has processes.
func (c CgroupFS) Populated(p string) (bool, error) {
	b, err := os.ReadFile(filepath.Join(c.abs(p), "cgroup.events"))
	if err != nil {
		return false, err
	}
	return strings.Contains(string(b), "populated 1"), nil
}

// Exists reports whether the cgroup directory exists.
func (c CgroupFS) Exists(p string) bool {
	_, err := os.Stat(c.abs(p))
	return err == nil
}

// Release moves every process of child back to its parent and removes the
// child. Nested cgroups below child (made by the app itself) are left in
// place if they are populated; then the child stays too.
func (c CgroupFS) Release(child string) error {
	parent := filepath.Dir(child)
	var errs []error
	for range 3 { // processes may fork while we move them
		pids, err := c.Procs(child)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if len(pids) == 0 {
			break
		}
		for _, pid := range pids {
			if err := c.Move(pid, parent); err != nil {
				errs = append(errs, fmt.Errorf("pid %d: %w", pid, err))
			}
		}
	}
	if err := os.Remove(c.abs(child)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// FindChildren returns all our child cgroups below base (e.g. left by a
// crashed daemon).
func (c CgroupFS) FindChildren(base string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(c.abs(base), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
				return nil
			}
			return err
		}
		if d.IsDir() && IsChild(d.Name()) {
			rel, _ := filepath.Rel(c.Root, p)
			out = append(out, "/"+rel)
			return filepath.SkipDir
		}
		return nil
	})
	return out, err
}

// Level is the depth of a cgroup path (/ = 0), as used by `socket cgroupv2
// level N`.
func Level(p string) int {
	p = strings.Trim(p, "/")
	if p == "" {
		return 0
	}
	return strings.Count(p, "/") + 1
}
