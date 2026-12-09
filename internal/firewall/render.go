package firewall

import (
	"fmt"
	"io"
	"net/netip"
	"strings"

	"github.com/google/nftables"
)

// Render writes the ruleset for spec in nft-like syntax (for --dry-run and
// debugging). The kernel version can be inspected with
// `sudo nft list table inet vpn_protector`.
func Render(w io.Writer, spec Spec) {
	rs := build(spec)
	fmt.Fprintf(w, "table inet %s {\n", TableName)
	for _, sd := range rs.Sets {
		flags := ""
		if sd.Set.Interval {
			flags = "; flags interval"
		}
		fmt.Fprintf(w, "  set %s { type %s%s", sd.Set.Name, sd.Set.KeyType.Name, flags)
		if el := renderElems(sd.Elems); el != "" {
			fmt.Fprintf(w, "; elements = { %s }", el)
		}
		fmt.Fprintln(w, " }")
	}
	for _, cd := range rs.Chains {
		c := cd.Chain
		fmt.Fprintf(w, "\n  chain %s {\n", c.Name)
		if c.Hooknum != nil {
			fmt.Fprintf(w, "    type %s hook %s priority %d; policy accept;\n", c.Type, hookName(*c.Hooknum), *c.Priority)
		}
		for _, r := range cd.Rules {
			fmt.Fprintf(w, "    %s\n", r.Text)
		}
		fmt.Fprintln(w, "  }")
	}
	fmt.Fprintln(w, "}")
}

func renderElems(elems []nftables.SetElement) string {
	var parts []string
	for i := 0; i < len(elems); i++ {
		start, _ := netip.AddrFromSlice(elems[i].Key)
		if i+1 < len(elems) && elems[i+1].IntervalEnd {
			end, _ := netip.AddrFromSlice(elems[i+1].Key)
			parts = append(parts, fmt.Sprintf("%s-%s", start, end.Prev()))
			i++
		} else {
			parts = append(parts, start.String()+"-end")
		}
	}
	if len(parts) > 12 {
		parts = append(parts[:12], fmt.Sprintf("… (%d ranges)", len(parts)))
	}
	return strings.Join(parts, ", ")
}

func hookName(h nftables.ChainHook) string {
	switch h {
	case *nftables.ChainHookOutput:
		return "output"
	case *nftables.ChainHookPostrouting:
		return "postrouting"
	}
	return fmt.Sprint(h)
}
