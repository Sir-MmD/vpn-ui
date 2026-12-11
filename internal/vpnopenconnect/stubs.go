package vpnopenconnect

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/backend"
)

type NftApplier interface {
	ApplyNftRules() error
}

type RadiusService struct{}

// SettingService is a minimal stand-in for the vpn-ui settings service. The
// RADIUS secret is empty until the RADIUS port lands, so OpenConnect uses its
// local ocpasswd mode.
type SettingService struct{}

func (SettingService) GetRadiusSecret() (string, error) { return "", nil }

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

func ownPrepareDir(path, core string) {
	_ = core
	_ = os.MkdirAll(path, 0o755)
}

func log2i(n int) int {
	l := 0
	for n > 1 {
		n >>= 1
		l++
	}
	return l
}

func prefixToMask(prefix int) string {
	m := net.CIDRMask(prefix, 32)
	return fmt.Sprintf("%d.%d.%d.%d", m[0], m[1], m[2], m[3])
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

func ovpnThirds(ranges []string) []int {
	var thirds []int
	seen := map[int]bool{}
	for _, sub := range subnetsOf(ranges) {
		parts := strings.Split(sub, ".")
		if len(parts) != 3 {
			continue
		}
		t, err := strconv.Atoi(parts[2])
		if err != nil || seen[t] {
			continue
		}
		seen[t] = true
		thirds = append(thirds, t)
	}
	sort.Ints(thirds)
	return thirds
}

func vpnBlock(ranges []string, base, fallbackID int) (net.IP, int) {
	thirds := ovpnThirds(ranges)
	if len(thirds) == 0 {
		return net.IPv4(10, byte(base), byte(fallbackID), 0).To4(), 24
	}
	count := len(thirds)
	blk := 1
	for blk < count {
		blk <<= 1
	}
	prefix := 24 - log2i(blk)
	minThird := thirds[0] &^ (blk - 1)
	return net.IPv4(10, byte(base), byte(minThird), 0).To4(), prefix
}

func applyCoreConfigOverride(protocol string, inboundID int, file, body string) string {
	_, _, _, _ = protocol, inboundID, file, body
	return body
}

func generateRadiusDictionary(dir string) error { _ = dir; return nil }

func ensureVpnPolicyRoute(run func(name string, args ...string) error) {
	const mark, table = 1, 100
	show, err := exec.CommandContext(context.Background(), "ip", "rule", "show").Output()
	if err != nil || !strings.Contains(string(show), "fwmark 0x1 lookup 100") {
		_ = run("ip", "rule", "add", "fwmark", strconv.Itoa(mark), "lookup", strconv.Itoa(table))
	}
	_ = run("ip", "route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", strconv.Itoa(table))
}

func probeCmd(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).Output()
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
