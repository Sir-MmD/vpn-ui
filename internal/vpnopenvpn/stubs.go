package vpnopenvpn

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/backend"
)

// NftApplier is the packet-path hook. Phase 8a ships config generation only, so
// the field is nil until the OpenVPN nft/TPROXY renderer lands in 8b.
type NftApplier interface {
	ApplyNftRules() error
}

// RadiusService is the vpn-ui RADIUS auth/accounting service. It is not ported
// yet; the field exists so the config generation code matches the original API.
type RadiusService struct{}

// procManager is an inert daemon supervisor for Phase 8a. Phase 8b replaces it
// with the real process manager (or systemd units).
type procManager struct{}

func (m *procManager) Start(name, bin string, args, env []string, dir string) error {
	_ = name
	_ = bin
	_ = args
	_ = env
	_ = dir
	return nil
}

func (m *procManager) Stop(name string) error {
	_ = name
	return nil
}

func (m *procManager) StopByPrefix(prefix string) {
	_ = prefix
}

func (m *procManager) namesWithPrefix(prefix string) []string {
	_ = prefix
	return nil
}

var procMgr = &procManager{}

func migrateFromSystemd() {}

// daemonBin resolves a bundled daemon (preferred) or a host binary from PATH.
func daemonBin(name string) string {
	if p := backend.DaemonPath(name); p != "" {
		return p
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return name
}

// ensureVpnPolicyRoute installs the fwmark policy rule and loopback route the
// TPROXY path needs. It is idempotent.
func ensureVpnPolicyRoute(run func(name string, args ...string) error) {
	const mark, table = 1, 100
	show, err := exec.CommandContext(context.Background(), "ip", "rule", "show").Output()
	if err != nil || !strings.Contains(string(show), "fwmark 0x1 lookup 100") {
		_ = run("ip", "rule", "add", "fwmark", strconv.Itoa(mark), "lookup", strconv.Itoa(table))
	}
	_ = run("ip", "route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", strconv.Itoa(table))
}

// ownPrepareDir ensures a panel-owned directory exists.
func ownPrepareDir(path, core string) {
	_ = core
	_ = os.MkdirAll(path, 0o755)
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

func ovpnThirds(udpRanges []string) []int {
	var thirds []int
	seen := map[int]bool{}
	for _, sub := range subnetsOf(udpRanges) {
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

func ovpnBlock(udpRanges []string, proto string, fallbackID int) (net.IP, int) {
	base := 2
	if proto == "tcp" {
		base = 3
	}
	return vpnBlock(udpRanges, base, fallbackID)
}

func applyCoreConfigOverride(protocol string, inboundID int, file, body string) string {
	_ = protocol
	_ = inboundID
	_ = file
	return body
}

func normUserLimitStrategy(s string) string {
	if s == "reject" {
		return "reject"
	}
	return "accept"
}

func mirrorOvpnSubnet(sub string) string {
	switch {
	case strings.HasPrefix(sub, "10.2."):
		return "10.3." + sub[len("10.2."):]
	case strings.HasPrefix(sub, "10.3."):
		return "10.2." + sub[len("10.3."):]
	}
	return sub
}

func ovpnSubnetsOrDefault(settings *openvpnSettings, proto string, id int) []string {
	subs := subnetsOf(settings.effectiveRanges())
	if len(subs) == 0 {
		second := 2
		if proto == "tcp" {
			second = 3
		}
		return []string{fmt.Sprintf("10.%d.%d", second, id)}
	}
	if proto == "tcp" {
		out := make([]string, len(subs))
		for i, s := range subs {
			out[i] = mirrorOvpnSubnet(s)
		}
		return out
	}
	return subs
}

func slotOr(slot *int, listIndex int) int {
	if slot != nil && *slot >= 0 {
		return *slot
	}
	return listIndex
}

func ipToU32(ip net.IP) (uint32, bool) {
	v4 := ip.To4()
	if v4 == nil {
		return 0, false
	}
	return uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3]), true
}

func u32ToIP(n uint32) net.IP {
	return net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n)).To4()
}

func ovpnBlockClientIP(netAddr net.IP, prefix, i int) string {
	base, ok := ipToU32(netAddr)
	if !ok {
		return ""
	}
	host := uint32(2 + i)
	size := uint32(1) << uint(32-prefix)
	if host >= size-1 {
		return ""
	}
	return u32ToIP(base + host).String()
}

func accountsPerSubnet(k int) int {
	k = normUserLimit(k)
	if k == 1 {
		return 253
	}
	n := 255/k - 1
	if n < 0 {
		n = 0
	}
	return n
}

func vpnAccountBlock(subnets []string, i, k int) (subnet string, hostBase int, ok bool) {
	k = normUserLimit(k)
	per := accountsPerSubnet(k)
	if per <= 0 {
		return "", 0, false
	}
	sIdx := i / per
	sub := i % per
	if sIdx >= len(subnets) {
		return "", 0, false
	}
	return subnets[sIdx], (sub + 1) * k, true
}

func vpnAccountDeviceIPs(subnets []string, i, k int) []string {
	kk := normUserLimit(k)
	subnet, hostBase, ok := vpnAccountBlock(subnets, i, kk)
	if !ok {
		return nil
	}
	out := make([]string, 0, kk)
	for d := 0; d < kk; d++ {
		out = append(out, fmt.Sprintf("%s.%d", subnet, hostBase+d))
	}
	return out
}

func minNonZero(a, b int) int {
	if a <= 0 {
		return b
	}
	if b <= 0 {
		return a
	}
	if a < b {
		return a
	}
	return b
}

func resolveUserLimitOverride(k int, override *int) int {
	if override == nil || *override < 1 {
		return k
	}
	return minNonZero(k, *override)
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
