// Command vpn-protectorctl controls vpn-protectord over the system D-Bus.
//
// M0: skeleton only; commands are wired up in M4.
package main

import (
	"fmt"
	"os"

	"vpn-protector/internal/buildinfo"
)

const usage = `usage: vpn-protectorctl <command> [args]

commands:
  version                       print version
  status                        show VPN / routing status            (M4)
  rules                         list rules                           (M4)
  add <type> <value> <action>   add rule: type domain|cidr|country|app,
                                action direct|vpn                    (M4)
  remove <type> <value>         remove rule                          (M4)
  mode vpn-default|direct-default                                    (M4)
  enable | disable              toggle rerouting                     (M4)
  log [-f]                      show recent events                   (M4)
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version", "--version", "-v":
		fmt.Println("vpn-protectorctl", buildinfo.String())
	case "help", "--help", "-h":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "vpn-protectorctl: command %q is not implemented yet\n", os.Args[1])
		os.Exit(1)
	}
}
