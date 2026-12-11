package vpngre

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/mhsanaei/3x-ui/v3/internal/logger"

	"github.com/vishvananda/netlink"
)

// GRE ownership manifest. The data plane creates kernel netdevs, FOU ports and
// ethtool changes; it may only remove or restore things it actually created.
// Keeping a small manifest is what makes a restart safe: without it, a panel
// could delete an operator's own interface whose name happens to look like ours.
const (
	ownIface   = "iface"
	ownFouPort = "fouport"
	ownEthtool = "ethtool"
)

var (
	ownMu       sync.Mutex
	ownPath     = "/etc/vpn-ui/gre-ownership.json"
	ownManifest = map[string]map[string]string{}
	ownLoad     sync.Once
)

func loadOwnership() {
	ownLoad.Do(func() {
		data, err := os.ReadFile(ownPath)
		if err != nil {
			if !os.IsNotExist(err) {
				logger.Warning("GRE: read ownership manifest:", err)
			}
			return
		}
		if err := json.Unmarshal(data, &ownManifest); err != nil {
			logger.Warning("GRE: parse ownership manifest; treating everything as foreign:", err)
			ownManifest = map[string]map[string]string{}
		}
	})
}

func saveOwnership() {
	if err := os.MkdirAll(filepath.Dir(ownPath), 0o755); err != nil {
		logger.Warning("GRE: create ownership dir:", err)
		return
	}
	data, err := json.MarshalIndent(ownManifest, "", "  ")
	if err != nil {
		logger.Warning("GRE: encode ownership manifest:", err)
		return
	}
	tmp := ownPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		logger.Warning("GRE: write ownership manifest:", err)
		return
	}
	if err := os.Rename(tmp, ownPath); err != nil {
		logger.Warning("GRE: install ownership manifest:", err)
	}
}

func ownClaim(kind, id, core string) {
	loadOwnership()
	ownMu.Lock()
	defer ownMu.Unlock()
	if ownManifest[kind] == nil {
		ownManifest[kind] = map[string]string{}
	}
	ownManifest[kind][id] = core
	saveOwnership()
}

func ownIfaceCreated(name, core string) { ownClaim(ownIface, name, core) }

// ownClaimPrev records a value we changed and its previous value. GRE's only
// current use is ethtool offload, which is best-effort; the previous value is
// kept so a future uninstall can restore it.
func ownClaimPrev(kind, id, core, prev, note string) {
	loadOwnership()
	ownMu.Lock()
	defer ownMu.Unlock()
	if ownManifest[kind] == nil {
		ownManifest[kind] = map[string]string{}
	}
	ownManifest[kind][id] = core + "\x00" + prev + "\x00" + note
	saveOwnership()
}

// ownForbidsDelete reports whether an artifact is NOT ours. Absence from the
// manifest fails closed: we must not delete something we cannot prove we made.
func ownForbidsDelete(kind, id string) bool {
	loadOwnership()
	ownMu.Lock()
	defer ownMu.Unlock()
	v, ok := ownManifest[kind][id]
	return !ok || strings.HasPrefix(v, "note:")
}

func ownRemoveEntry(kind, id string) {
	loadOwnership()
	ownMu.Lock()
	defer ownMu.Unlock()
	if ownManifest[kind] == nil {
		return
	}
	delete(ownManifest[kind], id)
	saveOwnership()
}

var (
	greP2pNameRe     = regexp.MustCompile(`^gre[0-9]+_[0-9]+_[0-9]+$`)
	greP2pHashNameRe = regexp.MustCompile(`^gre[0-9a-f]{8}$`)
	greCatNameRe     = regexp.MustCompile(`^grecat[0-9a-f]{4}$`)
)

// greOwnedName reports whether a netdev name has the exact shape this service
// generates. gre0 is excluded: it is the kernel's fallback device and PPTP
// shares it.
func greOwnedName(name string) bool {
	if name == "gre0" {
		return false
	}
	return greP2pNameRe.MatchString(name) ||
		greP2pHashNameRe.MatchString(name) ||
		greCatNameRe.MatchString(name)
}

// greOwnsLink is the full ownership test: our name shape, a real GRE tunnel, and
// a manifest entry that says we created it.
func greOwnsLink(l netlink.Link) bool {
	name := l.Attrs().Name
	if !greOwnedName(name) {
		return false
	}
	if _, ok := l.(*netlink.Gretun); !ok {
		return false
	}
	return !ownForbidsDelete(ownIface, name)
}

// ownState is what the manifest says about an artifact. mayDelete is only true
// for an entry this panel created.
type ownState struct {
	value string
	found bool
}

func (s ownState) mayDelete() bool {
	return s.found && !strings.HasPrefix(s.value, "note:")
}

func ownStateOf(kind, id string) (ownState, bool) {
	loadOwnership()
	ownMu.Lock()
	defer ownMu.Unlock()
	v, ok := ownManifest[kind][id]
	return ownState{value: v, found: ok}, ok
}

// ownNote records an artifact that was already on the host, so it is never
// deleted. It is stored as an owned entry only for bookkeeping; mayDelete stays
// false because a pre-existing note is not a creation claim. The simplified
// manifest stores a "note:" prefix and ownForbidsDelete treats it as foreign.
func ownNote(kind, id, core, note string) {
	loadOwnership()
	ownMu.Lock()
	defer ownMu.Unlock()
	if ownManifest[kind] == nil {
		ownManifest[kind] = map[string]string{}
	}
	ownManifest[kind][id] = "note:" + core + "\x00" + note
	saveOwnership()
}

// ensureVpnPolicyRoute makes the fwmark policy rule and loopback route the
// TPROXY path needs. It is idempotent: the rule is only added when the kernel
// does not already show it.
func ensureVpnPolicyRoute(run func(name string, args ...string) error) {
	const mark, table = 1, 100
	show, err := exec.CommandContext(context.Background(), "ip", "rule", "show").Output()
	if err != nil || !strings.Contains(string(show), "fwmark 0x1 lookup "+itoa(table)) {
		_ = run("ip", "rule", "add", "fwmark", itoa(mark), "lookup", itoa(table))
	}
	_ = run("ip", "route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", itoa(table))
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

// moduleAvailable reports whether a module is loaded, built in, or loadable.
func moduleAvailable(name string) bool {
	if _, err := os.Stat("/sys/module/" + name); err == nil {
		return true
	}
	return exec.CommandContext(context.Background(), "modprobe", "-nq", name).Run() == nil
}
