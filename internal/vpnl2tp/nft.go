package vpnl2tp

import (
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strings"
)

type nftApplier struct{ svc *L2tpService }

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

type l2tpNftPlan struct {
	Subnet string
	Port   int
}

func (s *L2tpService) renderNft() string {
	inbounds, err := s.GetL2tpInbounds()
	if err != nil {
		return "add table inet vpnl2tp\nflush table inet vpnl2tp\n"
	}
	var plans []l2tpNftPlan
	for _, inbound := range inbounds {
		if !inbound.Enable {
			continue
		}
		port := s.GetTproxyPort(inbound)
		for _, sub := range s.GetSubnetsForInbound(inbound) {
			plans = append(plans, l2tpNftPlan{
				Subnet: fmt.Sprintf("%s.0/24", sub),
				Port:   port,
			})
		}
	}
	return renderL2tpNft(plans, s.rawL2tpBlocked(inbounds))
}

func renderL2tpNft(plans []l2tpNftPlan, blockRaw bool) string {
	sort.Slice(plans, func(i, j int) bool {
		if plans[i].Subnet != plans[j].Subnet {
			return plans[i].Subnet < plans[j].Subnet
		}
		return plans[i].Port < plans[j].Port
	})
	var b strings.Builder
	b.WriteString("add table inet vpnl2tp\n")
	b.WriteString("flush table inet vpnl2tp\n")
	b.WriteString("add chain inet vpnl2tp prerouting { type filter hook prerouting priority mangle; policy accept; }\n")
	b.WriteString("add rule inet vpnl2tp prerouting fib daddr type local accept\n")
	for _, plan := range plans {
		fmt.Fprintf(&b,
			"add rule inet vpnl2tp prerouting ip saddr %s meta l4proto { tcp, udp } tproxy ip to :%d meta mark set 1 accept\n",
			plan.Subnet, plan.Port)
	}
	b.WriteString("add chain inet vpnl2tp input { type filter hook input priority filter; policy accept; }\n")
	if blockRaw {
		b.WriteString("add rule inet vpnl2tp input udp dport 1701 meta secpath exists accept\n")
		b.WriteString("add rule inet vpnl2tp input udp dport 1701 drop\n")
	}
	return b.String()
}
