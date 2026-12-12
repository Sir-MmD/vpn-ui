package vpnsstp

import (
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strings"
)

type nftApplier struct{ svc *SstpService }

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

type sstpNftPlan struct {
	Subnet string
	Port   int
}

func (s *SstpService) renderNft() string {
	inbounds, err := s.GetSstpInbounds()
	if err != nil {
		return "add table inet vpnsstp\nflush table inet vpnsstp\n"
	}
	var plans []sstpNftPlan
	for _, inbound := range inbounds {
		if !inbound.Enable {
			continue
		}
		port := s.GetTproxyPort(inbound)
		for _, sub := range s.GetSubnetsForInbound(inbound) {
			plans = append(plans, sstpNftPlan{
				Subnet: fmt.Sprintf("%s.0/24", sub),
				Port:   port,
			})
		}
	}
	return renderSstpNft(plans)
}

// renderSstpNft is the pure rule generator; tests pin its shape and order.
func renderSstpNft(plans []sstpNftPlan) string {
	sort.Slice(plans, func(i, j int) bool {
		if plans[i].Subnet != plans[j].Subnet {
			return plans[i].Subnet < plans[j].Subnet
		}
		return plans[i].Port < plans[j].Port
	})
	var b strings.Builder
	b.WriteString("add table inet vpnsstp\n")
	b.WriteString("flush table inet vpnsstp\n")
	b.WriteString("add chain inet vpnsstp prerouting { type filter hook prerouting priority mangle; policy accept; }\n")
	b.WriteString("add rule inet vpnsstp prerouting fib daddr type local accept\n")
	for _, plan := range plans {
		fmt.Fprintf(&b,
			"add rule inet vpnsstp prerouting ip saddr %s meta l4proto { tcp, udp } tproxy ip to :%d meta mark set 1 accept\n",
			plan.Subnet, plan.Port)
	}
	return b.String()
}
