package vpnopenvpn

import (
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strings"
)

type nftApplier struct{ svc *OpenVpnService }

func (a *nftApplier) ApplyNftRules() error {
	script := a.svc.renderNft()
	cmd := exec.CommandContext(context.Background(), "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft apply: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

type ovpnNftPlan struct {
	Iface  string
	Subnet string
	Port   int
}

func (s *OpenVpnService) renderNft() string {
	inbounds, err := s.GetOpenVpnInbounds()
	if err != nil {
		return "add table inet vpnopenvpn\nflush table inet vpnopenvpn\n"
	}
	var plans []ovpnNftPlan
	for _, inbound := range inbounds {
		if !inbound.Enable {
			continue
		}
		settings, err := s.parseSettings(inbound)
		if err != nil {
			continue
		}
		port := s.GetTproxyPort(inbound)
		for _, proto := range []string{"udp", "tcp"} {
			var on bool
			if proto == "udp" {
				on = settings.udpEnabled()
			} else {
				on = settings.tcpEnabled()
			}
			if !on {
				continue
			}
			netAddr, prefix := ovpnBlockFor(inbound, settings, proto)
			plans = append(plans, ovpnNftPlan{
				Iface:  fmt.Sprintf("tun-ovpn-%d-%s", inbound.Id, proto[:1]),
				Subnet: fmt.Sprintf("%s/%d", netAddr.String(), prefix),
				Port:   port,
			})
		}
	}
	return renderOpenVpnNft(plans)
}

// renderOpenVpnNft is the pure rule generator; tests pin its shape and order.
func renderOpenVpnNft(plans []ovpnNftPlan) string {
	sort.Slice(plans, func(i, j int) bool {
		if plans[i].Iface != plans[j].Iface {
			return plans[i].Iface < plans[j].Iface
		}
		return plans[i].Subnet < plans[j].Subnet
	})
	var b strings.Builder
	b.WriteString("add table inet vpnopenvpn\n")
	b.WriteString("flush table inet vpnopenvpn\n")
	b.WriteString("add chain inet vpnopenvpn prerouting { type filter hook prerouting priority mangle; policy accept; }\n")
	b.WriteString("add rule inet vpnopenvpn prerouting fib daddr type local accept\n")
	for _, plan := range plans {
		fmt.Fprintf(&b,
			"add rule inet vpnopenvpn prerouting iifname %q ip saddr %s meta l4proto { tcp, udp } tproxy ip to :%d meta mark set 1 accept\n",
			plan.Iface, plan.Subnet, plan.Port)
	}
	return b.String()
}
