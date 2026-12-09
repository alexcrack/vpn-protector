// Package buildinfo carries version information injected at link time:
//
//	go build -ldflags "-X vpn-protector/internal/buildinfo.Version=1.2.3"
package buildinfo

import "runtime/debug"

var Version = "dev"

// String returns the version plus the VCS revision when available.
func String() string {
	v := Version
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 12 {
				v += " (" + s.Value[:12] + ")"
			}
		}
	}
	return v
}
