package vpngre

import (
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strings"
)

// nftApplier is the GRE-only packet-path renderer. It is deliberately narrower
// than vpn-ui's generic nft service: only the GRE TPROXY path, disabled-account
// drops, and the policy mark are needed here.
type nftApplier struct {
	svc *GreService
}

func (a *nftApplier) ApplyNftRules() error {
	script, err := a.svc.renderNft()
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(context.Background(), "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft apply: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

type greNftPlan struct {
	Port int
	View GreNftView
}

func (s *GreService) renderNft() (string, error) {
	inbounds, err := s.GetGreInbounds()
	if err != nil {
		return "", err
	}
	plans := make([]greNftPlan, 0, len(inbounds))
	for _, inbound := range inbounds {
		if !inbound.Enable {
			continue
		}
		settings, err := s.parseSettings(inbound)
		if err != nil {
			continue
		}
		plans = append(plans, greNftPlan{
			Port: s.GetTproxyPort(inbound),
			View: s.NftView(inbound, settings),
		})
	}
	return renderGreNft(plans), nil
}

// renderGreNft is the pure rule generator; tests pin its ordering and escaping.
func renderGreNft(plans []greNftPlan) string {
	var b strings.Builder
	b.WriteString("add table inet vpngre\n")
	b.WriteString("flush table inet vpngre\n")
	b.WriteString("add chain inet vpngre prerouting { type filter hook prerouting priority mangle; policy accept; }\n")
	b.WriteString("add rule inet vpngre prerouting fib daddr type local accept\n")

	// Blocked accounts are emitted before any tproxy rule so a disabled or
	// over-quota account cannot fall through to an allowed catch-all.
	var blocked []string
	for _, plan := range plans {
		blocked = append(blocked, plan.View.Blocked...)
	}
	sort.Strings(blocked)
	for _, cidr := range blocked {
		fmt.Fprintf(&b, "add rule inet vpngre prerouting ip saddr %s drop\n", cidr)
	}

	ifaces := make([]string, 0)
	for _, plan := range plans {
		for iface := range plan.View.Allowed {
			ifaces = append(ifaces, iface)
		}
	}
	sort.Strings(ifaces)
	seenIface := map[string]bool{}
	for _, iface := range ifaces {
		if seenIface[iface] {
			continue
		}
		seenIface[iface] = true
		for _, plan := range plans {
			ips, ok := plan.View.Allowed[iface]
			if !ok {
				continue
			}
			sort.Strings(ips)
			for _, ip := range ips {
				fmt.Fprintf(&b,
					"add rule inet vpngre prerouting iifname %q meta l4proto { tcp, udp } ip saddr %s tproxy ip to :%d meta mark set 1 accept\n",
					iface, ip, plan.Port)
			}
		}
	}
	return b.String()
}

// Status is the API-visible GRE runtime state.
type Status struct {
	Inbounds   int      `json:"inbounds"`
	Interfaces []string `json:"interfaces"`
	TproxyPort []int    `json:"tproxyPorts"`
}

func RuntimeStatus() Status {
	svc := Default()
	status := Status{Interfaces: []string{}, TproxyPort: []int{}}
	if inbounds, err := svc.GetGreInbounds(); err == nil {
		status.Inbounds = len(inbounds)
		for _, inbound := range inbounds {
			status.TproxyPort = append(status.TproxyPort, svc.GetTproxyPort(inbound))
		}
	}
	for name := range svc.currentIfaces() {
		status.Interfaces = append(status.Interfaces, name)
	}
	sort.Strings(status.Interfaces)
	sort.Ints(status.TproxyPort)
	return status
}
