package vpnpptp

import (
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strings"
)

type nftApplier struct{ svc *PptpService }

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

type pptpNftPlan struct {
	Subnet string
	Port   int
}

func (s *PptpService) renderNft() string {
	inbounds, err := s.GetPptpInbounds()
	if err != nil {
		return "add table inet vpnpptp\nflush table inet vpnpptp\n"
	}
	var plans []pptpNftPlan
	for _, inbound := range inbounds {
		if !inbound.Enable {
			continue
		}
		port := s.GetTproxyPort(inbound)
		for _, sub := range s.GetSubnetsForInbound(inbound) {
			plans = append(plans, pptpNftPlan{
				Subnet: fmt.Sprintf("%s.0/24", sub),
				Port:   port,
			})
		}
	}
	return renderPptpNft(plans)
}

func renderPptpNft(plans []pptpNftPlan) string {
	sort.Slice(plans, func(i, j int) bool {
		if plans[i].Subnet != plans[j].Subnet {
			return plans[i].Subnet < plans[j].Subnet
		}
		return plans[i].Port < plans[j].Port
	})
	var b strings.Builder
	b.WriteString("add table inet vpnpptp\n")
	b.WriteString("flush table inet vpnpptp\n")
	b.WriteString("add chain inet vpnpptp prerouting { type filter hook prerouting priority mangle; policy accept; }\n")
	b.WriteString("add rule inet vpnpptp prerouting fib daddr type local accept\n")
	for _, plan := range plans {
		fmt.Fprintf(&b,
			"add rule inet vpnpptp prerouting ip saddr %s meta l4proto { tcp, udp } tproxy ip to :%d meta mark set 1 accept\n",
			plan.Subnet, plan.Port)
	}
	return b.String()
}
