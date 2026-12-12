package vpnopenconnect

import (
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strings"
)

type nftApplier struct{ svc *OcservService }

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

type ocservNftPlan struct {
	Iface  string
	Subnet string
	Port   int
}

func (s *OcservService) renderNft() string {
	inbounds, err := s.GetOcservInbounds()
	if err != nil {
		return "add table inet vpnopenconnect\nflush table inet vpnopenconnect\n"
	}
	var plans []ocservNftPlan
	for _, inbound := range inbounds {
		if !inbound.Enable {
			continue
		}
		settings, err := s.parseSettings(inbound)
		if err != nil {
			continue
		}
		netAddr, prefix := ocservBlockFor(inbound, settings)
		plans = append(plans, ocservNftPlan{
			Iface:  fmt.Sprintf("ocserv-%d", inbound.Id),
			Subnet: fmt.Sprintf("%s/%d", netAddr.String(), prefix),
			Port:   s.GetTproxyPort(inbound),
		})
	}
	return renderOcservNft(plans)
}

func renderOcservNft(plans []ocservNftPlan) string {
	sort.Slice(plans, func(i, j int) bool { return plans[i].Iface < plans[j].Iface })
	var b strings.Builder
	b.WriteString("add table inet vpnopenconnect\n")
	b.WriteString("flush table inet vpnopenconnect\n")
	b.WriteString("add chain inet vpnopenconnect prerouting { type filter hook prerouting priority mangle; policy accept; }\n")
	b.WriteString("add rule inet vpnopenconnect prerouting fib daddr type local accept\n")
	for _, plan := range plans {
		fmt.Fprintf(&b,
			"add rule inet vpnopenconnect prerouting iifname %q ip saddr %s meta l4proto { tcp, udp } tproxy ip to :%d meta mark set 1 accept\n",
			plan.Iface, plan.Subnet, plan.Port)
	}
	return b.String()
}
