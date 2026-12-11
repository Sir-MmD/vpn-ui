package vpnsstp

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/backend"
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

// accelBin resolves the bundled accel-ppp launcher (accel-pppd / accel-cmd) before
// falling back to a host install. The bundle is a relocatable tree, not a flat
// BinDir binary, so backend.AccelBinPath is the resolver that knows about it.
func accelBin(name string) string {
	if p := backend.AccelBinPath(name); p != "" {
		return p
	}
	return daemonBin(name)
}

func ownPrepareDir(path, core string) {
	_ = core
	_ = os.MkdirAll(path, 0o755)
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

func applyCoreConfigOverride(protocol string, inboundID int, file, body string) string {
	_, _, _, _ = protocol, inboundID, file, body
	return body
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

const (
	maxUserLimit   = 64
	noLimitDevices = 16
)

func normUserLimit(k int) int {
	if k == 0 {
		return noLimitDevices
	}
	if k < 1 {
		return 1
	}
	if k > maxUserLimit {
		return maxUserLimit
	}
	return k
}

// effectiveUserLimit resolves a User Limit pointer: absent -> 1, explicit 0 ->
// the no-limit block, other values clamp to [1,64].
func effectiveUserLimit(p *int) int {
	if p == nil {
		return 1
	}
	return normUserLimit(*p)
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
