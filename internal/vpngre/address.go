package vpngre

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

const (
	// maxUserLimit is the largest per-account device block vpn-ui supports.
	maxUserLimit = 64
	// noLimitDevices is the block an explicit userLimit=0 gives the PPP-family
	// protocols. GRE sizes its block with wgcEffectiveK instead (0 means max),
	// but the shared account-block math still normalizes through this value for
	// any non-zero K.
	noLimitDevices = 16
)

// protocolBase returns the second octet of a protocol's /16. GRE is 10.9/16.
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

// parseRange parses one "A.B.C.s-A.B.C.e" range (also accepts the "A.B.C.s-e"
// last-octet shorthand). Both ends must lie in the same /24 and start <= end.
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
	if end == nil {
		return nil, nil, false
	}
	if start[0] != end[0] || start[1] != end[1] || start[2] != end[2] || start[3] > end[3] {
		return nil, nil, false
	}
	return start, end, true
}

func rangeSubnet(s string) string {
	start, _, ok := parseRange(s)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d", start[0], start[1], start[2])
}

func subnetsOf(ranges []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range ranges {
		if p := rangeSubnet(r); p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func defaultRange(subnet string) string {
	return fmt.Sprintf("%s.2-%s.254", subnet, subnet)
}

// computeVpnClientIP computes the deterministic IP for the client at the given
// index by walking the inbound's ranges in order.
func computeVpnClientIP(ranges []string, inboundID, clientIndex int, protocol string) net.IP {
	if len(ranges) == 0 {
		ranges = []string{defaultRange(fmt.Sprintf("10.%d.%d", protocolBase(protocol), inboundID))}
	}
	remaining := clientIndex
	for _, r := range ranges {
		start, end, ok := parseRange(r)
		if !ok {
			continue
		}
		capacity := int(end[3]) - int(start[3]) + 1
		if remaining < capacity {
			ip := make(net.IP, 4)
			copy(ip, start)
			ip[3] += byte(remaining)
			return ip
		}
		remaining -= capacity
	}
	return nil
}

// pppSubnetsOrDefault returns the ordered /24 prefixes an inbound owns, falling
// back to the legacy id-derived /24 when none are stored.
func pppSubnetsOrDefault(ranges []string, proto string, id int) []string {
	if subs := subnetsOf(ranges); len(subs) > 0 {
		return subs
	}
	return []string{fmt.Sprintf("10.%d.%d", protocolBase(proto), id)}
}

// log2i returns the base-2 log of a power of two (0 for values <= 1).
func log2i(n int) int {
	l := 0
	for n > 1 {
		n >>= 1
		l++
	}
	return l
}

// slotOr returns the account's stored slot, falling back to its list position.
func slotOr(slot *int, listIndex int) int {
	if slot != nil && *slot >= 0 {
		return *slot
	}
	return listIndex
}

// wgcEffectiveK resolves a GRE User Limit into an account block size. Absent
// (nil) or 1 is a single /32; explicit 0 is the maximum 64-device block; other
// values clamp to [1,64].
func wgcEffectiveK(p *int) int {
	if p == nil {
		return 1
	}
	k := *p
	if k == 0 {
		return maxUserLimit
	}
	if k < 1 {
		return 1
	}
	if k > maxUserLimit {
		return maxUserLimit
	}
	return k
}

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

// accountsPerSubnet is how many K-sized account blocks fit in one /24.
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

// vpnAccountBlock maps account index i to its (/24 prefix, first-host octet)
// under user limit k>=2, walking the ordered /24 prefixes.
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

// nextPow2 returns the smallest power of two >= n (>=1).
func nextPow2(n int) int {
	p := 1
	for p < n {
		p <<= 1
	}
	return p
}
