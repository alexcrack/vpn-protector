package vpnstate

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

// Format writes a human-readable status report.
func (st State) Format(w io.Writer) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	p := func(k, format string, a ...any) { fmt.Fprintf(tw, "%s\t"+format+"\n", append([]any{k}, a...)...) }

	if st.VPNActive {
		var names []string
		for _, v := range st.VPNs {
			if v.Active {
				names = append(names, v.Name)
			}
		}
		p("VPN:", "CONNECTED (%s)", strings.Join(names, ", "))
	} else {
		p("VPN:", "disconnected")
	}
	p("Uplink IPv4:", "%s", fmtUplink(st.Uplink4))
	p("Uplink IPv6:", "%s", fmtUplink(st.Uplink6))
	p("Egress IPv4:", "%s", fmtEgress(st.Egress4))
	p("Egress IPv6:", "%s", fmtEgress(st.Egress6))
	if st.NM.Available {
		vpn := "none"
		if len(st.NM.VPNConnections) > 0 {
			vpn = strings.Join(st.NM.VPNConnections, "; ")
		}
		p("NetworkManager:", "%s; VPN connections: %s", st.NM.State, vpn)
	} else {
		p("NetworkManager:", "not available")
	}
	tw.Flush()

	if len(st.VPNs) > 0 {
		fmt.Fprintln(w, "\nTunnel interfaces:")
		tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		for _, v := range st.VPNs {
			state := "down"
			if v.Up {
				state = "up"
			}
			route := "no default route"
			if len(v.DefaultTables) > 0 {
				var t []string
				for _, id := range v.DefaultTables {
					t = append(t, tableName(id))
				}
				route = "default route in table " + strings.Join(t, ", ")
			}
			active := ""
			if v.Active {
				active = "ACTIVE"
			}
			nm := ""
			if v.NMName != "" {
				nm = "NM: " + v.NMName
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n", v.Name, v.Kind, state, active, route, nm)
		}
		tw.Flush()
	}
	if len(st.Warnings) > 0 {
		fmt.Fprintln(w, "\nWarnings:")
		for _, x := range st.Warnings {
			fmt.Fprintln(w, "  !", x)
		}
	}
}

func fmtUplink(u *Uplink) string {
	if u == nil {
		return "none"
	}
	if u.Gateway.IsValid() {
		return fmt.Sprintf("%s via %s (metric %d)", u.Name, u.Gateway, u.Metric)
	}
	return fmt.Sprintf("%s (device route, metric %d)", u.Name, u.Metric)
}

func fmtEgress(e *Egress) string {
	if e == nil {
		return "unreachable"
	}
	via := "direct"
	if e.ViaVPN {
		via = "VPN"
	}
	return fmt.Sprintf("%s [%s] (route to %s)", e.Name, via, e.Target)
}

func tableName(id int) string {
	switch id {
	case TableMain:
		return "main"
	case 253:
		return "default"
	}
	return fmt.Sprint(id)
}
