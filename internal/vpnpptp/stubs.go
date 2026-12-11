package vpnpptp

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/backend"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
)

type NftApplier interface {
	ApplyNftRules() error
}

func migrateFromSystemd() {}

func daemonBin(name string) string {
	if p := backend.DaemonPath(name); p != "" {
		return p
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return name
}

// ensurePppdBundle extracts and links the relocatable pppd when the host has no
// pppd of its own. pptpd execs pppd for every connection, and the bundled pppd
// needs its plugin dir and OpenSSL legacy provider to negotiate MS-CHAP/MPPE.
func ensurePppdBundle() {
	if !backend.HasPppdBundle() {
		return
	}
	if err := backend.ExtractPppdBundle(); err != nil {
		logger.Warning("PPTP: failed to extract pppd bundle:", err)
		return
	}
	if err := backend.LinkSystemPppd(); err != nil {
		logger.Debug("PPTP: pppd symlink:", err)
	}
	if err := backend.LinkPluginDir(); err != nil {
		logger.Debug("PPTP: pppd plugin dir:", err)
	}
}

// pppdEnv points bundled pppd's OpenSSL at the bundled legacy provider, which
// MS-CHAP/MPPE need. Empty when the host pppd is used.
func pppdEnv() []string {
	if backend.UsingBundledPppd() {
		return []string{"OPENSSL_MODULES=" + backend.OpenSSLModules}
	}
	return nil
}

// pptpdArgs returns pptpd's foreground args plus the bundled pppd when in use.
func pptpdArgs() []string {
	args := []string{"--fg"}
	if backend.UsingBundledPppd() {
		args = append(args, "--ppp", backend.PppdBundled)
	}
	return args
}

// linkPptpCtrl points pptpd's compiled-in pptpctrl path at the extracted bundle.
func linkPptpCtrl() {
	if err := backend.LinkPptpCtrl(); err != nil {
		logger.Warning("PPTP: failed to link pptpctrl:", err)
	}
}

func protocolBase(proto string) int {
	switch proto {
	case "pptp":
		return 1
	case "openvpn":
		return 2
	case "openconnect":
		return 4
	case "sstp":
		return 5
	case "ikev2":
		return 6
	case "wg-c":
		return 7
	case "awg":
		return 8
	case "gre":
		return 9
	default:
		return 0
	}
}

func parseRange(s string) (start, end net.IP, ok bool) {
	s = strings.TrimSpace(s)
	i := strings.IndexByte(s, '-')
	if i < 0 {
		return nil, nil, false
	}
	start = net.ParseIP(strings.TrimSpace(s[:i])).To4()
	if start == nil {
		return nil, nil, false
	}
	endStr := strings.TrimSpace(s[i+1:])
	if strings.Contains(endStr, ".") {
		end = net.ParseIP(endStr).To4()
	} else {
		last, err := strconv.Atoi(endStr)
		if err != nil || last < 0 || last > 255 {
			return nil, nil, false
		}
		end = net.IPv4(start[0], start[1], start[2], byte(last)).To4()
	}
	if end == nil || start[0] != end[0] || start[1] != end[1] || start[2] != end[2] || start[3] > end[3] {
		return nil, nil, false
	}
	return start, end, true
}

func subnetsOf(ranges []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range ranges {
		start, _, ok := parseRange(r)
		if !ok {
			continue
		}
		p := fmt.Sprintf("%d.%d.%d", start[0], start[1], start[2])
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func ensureVpnPolicyRoute(run func(name string, args ...string) error) {
	const mark, table = 1, 100
	show, err := exec.CommandContext(context.Background(), "ip", "rule", "show").Output()
	if err != nil || !strings.Contains(string(show), "fwmark 0x1 lookup 100") {
		_ = run("ip", "rule", "add", "fwmark", strconv.Itoa(mark), "lookup", strconv.Itoa(table))
	}
	_ = run("ip", "route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", strconv.Itoa(table))
}

func ValidateVpnUsername(username string) error {
	if username == "" {
		return nil
	}
	if strings.TrimSpace(username) != username {
		return fmt.Errorf("VPN username %q has leading or trailing whitespace", username)
	}
	for _, r := range username {
		if r < 0x20 || r == 0x7f || r == '>' {
			return fmt.Errorf("VPN username %q contains a control character or '>'", username)
		}
	}
	if strings.ContainsAny(username, " \t") {
		return fmt.Errorf("VPN username %q cannot contain spaces or tabs", username)
	}
	if strings.ContainsAny(username, "/\\") || username == "." || username == ".." {
		return fmt.Errorf("VPN username %q cannot contain a path separator", username)
	}
	return nil
}

func slotOr(slot *int, listIndex int) int {
	if slot != nil && *slot >= 0 {
		return *slot
	}
	return listIndex
}

func defaultRange(subnet string) string {
	return fmt.Sprintf("%s.2-%s.254", subnet, subnet)
}
