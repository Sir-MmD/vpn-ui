package vpnikv2

import (
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strings"
)

type nftApplier struct{ svc *Ikev2Service }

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

type ikev2NftPlan struct {
	Subnet string
	Port   int
}

func (s *Ikev2Service) renderNft() string {
	inbounds, err := s.GetIkev2Inbounds()
	if err != nil {
		return "add table inet vpnikv2\nflush table inet vpnikv2\n"
	}
	var plans []ikev2NftPlan
	for _, inbound := range inbounds {
		if !inbound.Enable {
			continue
		}
		port := s.GetTproxyPort(inbound)
		for _, sub := range s.GetSubnetsForInbound(inbound) {
			plans = append(plans, ikev2NftPlan{Subnet: sub + ".0/24", Port: port})
		}
	}
	return renderIkev2Nft(plans)
}

func renderIkev2Nft(plans []ikev2NftPlan) string {
	sort.Slice(plans, func(i, j int) bool {
		if plans[i].Subnet != plans[j].Subnet {
			return plans[i].Subnet < plans[j].Subnet
		}
		return plans[i].Port < plans[j].Port
	})
	var b strings.Builder
	b.WriteString("add table inet vpnikv2\n")
	b.WriteString("flush table inet vpnikv2\n")
	b.WriteString("add chain inet vpnikv2 prerouting { type filter hook prerouting priority mangle; policy accept; }\n")
	b.WriteString("add rule inet vpnikv2 prerouting fib daddr type local accept\n")
	for _, plan := range plans {
		fmt.Fprintf(&b,
			"add rule inet vpnikv2 prerouting ip saddr %s meta l4proto { tcp, udp } tproxy ip to :%d meta mark set 1 accept\n",
			plan.Subnet, plan.Port)
	}
	return b.String()
}
