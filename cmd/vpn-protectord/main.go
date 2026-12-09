// Command vpn-protectord is the privileged split-tunneling daemon.
//
// M0: configuration handling only; networking components arrive in M1+.
package main

import (
	"flag"
	"fmt"
	"os"

	"vpn-protector/internal/buildinfo"
	"vpn-protector/internal/config"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("vpn-protectord", flag.ContinueOnError)
	cfgPath := fs.String("config", config.DefaultPath, "path to config.json")
	check := fs.Bool("check-config", false, "validate the config file and exit")
	printDefault := fs.Bool("print-default-config", false, "print the default config and exit")
	version := fs.Bool("version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	switch {
	case *version:
		fmt.Println("vpn-protectord", buildinfo.String())
		return 0
	case *printDefault:
		b, err := config.Default().Marshal()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		os.Stdout.Write(b)
		return 0
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config error:", err)
		return 1
	}
	if *check {
		fmt.Printf("%s: OK (%d rules, mode %s)\n", *cfgPath, len(cfg.Rules), cfg.Mode)
		return 0
	}

	fmt.Fprintln(os.Stderr, "vpn-protectord: daemon mode is not implemented yet (milestone M1+)")
	return 1
}
