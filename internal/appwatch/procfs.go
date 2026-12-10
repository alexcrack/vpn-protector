package appwatch

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ProcFS reads process information from a procfs mount.
type ProcFS struct{ Root string } // "/proc"

// Read collects what matching needs. Kernel threads (no cmdline, no exe)
// return an error.
func (fs ProcFS) Read(pid int) (Proc, error) {
	dir := filepath.Join(fs.Root, strconv.Itoa(pid))
	p := Proc{PID: pid}
	cg, err := os.ReadFile(filepath.Join(dir, "cgroup"))
	if err != nil {
		return p, err
	}
	p.Cgroup = parseCgroup(cg)
	if p.Cgroup == "" {
		return p, errors.New("no cgroup v2 entry")
	}
	if comm, err := os.ReadFile(filepath.Join(dir, "comm")); err == nil {
		p.Comm = strings.TrimSuffix(string(comm), "\n")
	}
	if exe, err := os.Readlink(filepath.Join(dir, "exe")); err == nil {
		p.Exe = strings.TrimSuffix(exe, " (deleted)")
	}
	if cl, err := os.ReadFile(filepath.Join(dir, "cmdline")); err == nil && len(cl) > 0 {
		p.Args = strings.Split(strings.TrimSuffix(string(cl), "\x00"), "\x00")
	}
	if p.Exe == "" && len(p.Args) == 0 {
		return p, fmt.Errorf("pid %d: kernel thread or exited", pid)
	}
	if st, err := os.ReadFile(filepath.Join(dir, "status")); err == nil {
		p.PPID, p.UID = parseStatus(st)
	}
	return p, nil
}

// parseCgroup returns the cgroup v2 path ("0::/path").
func parseCgroup(b []byte) string {
	for _, line := range bytes.Split(b, []byte("\n")) {
		if rest, ok := bytes.CutPrefix(line, []byte("0::")); ok {
			return string(rest)
		}
	}
	return ""
}

func parseStatus(b []byte) (ppid int, uid uint32) {
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) == 0 {
			continue
		}
		switch k {
		case "PPid":
			ppid, _ = strconv.Atoi(f[0])
		case "Uid":
			u, _ := strconv.ParseUint(f[0], 10, 32)
			uid = uint32(u)
		}
	}
	return
}

// PIDs lists the process IDs (thread group leaders).
func (fs ProcFS) PIDs() ([]int, error) {
	ents, err := os.ReadDir(fs.Root)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, e := range ents {
		if pid, err := strconv.Atoi(e.Name()); err == nil && e.IsDir() {
			out = append(out, pid)
		}
	}
	return out, nil
}

// SocketInodes returns the inode numbers of the process's sockets.
func (fs ProcFS) SocketInodes(pid int) (map[uint32]bool, error) {
	dir := filepath.Join(fs.Root, strconv.Itoa(pid), "fd")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := map[uint32]bool{}
	for _, e := range ents {
		l, err := os.Readlink(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		if s, ok := strings.CutPrefix(l, "socket:["); ok {
			if n, err := strconv.ParseUint(strings.TrimSuffix(s, "]"), 10, 32); err == nil {
				out[uint32(n)] = true
			}
		}
	}
	return out, nil
}
