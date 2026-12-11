package vpnpptp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/util/json_util"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

// PptpService manages the single shared pptpd daemon, its PPP options and
// chap-secrets files, and the nftables/TPROXY path into Xray.
//
// Authentication is local in this phase. vpn-ui used the panel's in-process
// RADIUS server so each account could own a stable block of device IPs; the
// RADIUS bridge is not ported yet, so each enabled account gets one static
// address from its inbound's ranges in /etc/ppp/chap-secrets. That preserves
// deterministic addressing for one device per account; multi-device User Limit
// enforcement arrives with the RADIUS/accounting phase.
type PptpService struct {
	nftService NftApplier
	root       string // filesystem prefix overridden in tests; "" means /
}

type pptpSettings struct {
	ClientToClient    bool         `json:"clientToClient"`
	CrossInbound      bool         `json:"crossInbound"`
	UserLimit         *int         `json:"userLimit"`
	UserLimitStrategy string       `json:"userLimitStrategy"`
	IpRanges          []string     `json:"ipRanges"`
	IpRange           string       `json:"ipRange"`
	LocalIp           string       `json:"localIp"`
	Dns1              string       `json:"dns1"`
	Dns2              string       `json:"dns2"`
	Mtu               int          `json:"mtu"`
	Clients           []pptpClient `json:"clients"`
}

type pptpClient struct {
	ID       string `json:"id"`
	Password string `json:"password"`
	Email    string `json:"email"`
	Enable   bool   `json:"enable"`
	Slot     *int   `json:"slot"`
}

func (s *PptpService) GetPptpInbounds() ([]*model.Inbound, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound
	err := db.Model(model.Inbound{}).Where("protocol = ?", model.PPTP).Find(&inbounds).Error
	return inbounds, err
}

func (s *PptpService) parseSettings(inbound *model.Inbound) (*pptpSettings, error) {
	settings := &pptpSettings{}
	err := json.Unmarshal([]byte(inbound.Settings), settings)
	return settings, err
}

func (o *pptpSettings) effectiveRanges() []string {
	if len(o.IpRanges) > 0 {
		return o.IpRanges
	}
	if o.IpRange != "" {
		return []string{o.IpRange}
	}
	return nil
}

func (s *PptpService) GetSubnetsForInbound(inbound *model.Inbound) []string {
	if settings, err := s.parseSettings(inbound); err == nil {
		if subs := subnetsOf(settings.effectiveRanges()); len(subs) > 0 {
			return subs
		}
	}
	return []string{fmt.Sprintf("10.%d.%d", protocolBase("pptp"), inbound.Id)}
}

func (s *PptpService) GetSubnetForInbound(inbound *model.Inbound) string {
	return s.GetSubnetsForInbound(inbound)[0]
}

func (s *PptpService) GetTproxyPort(inbound *model.Inbound) int {
	return 12300 + inbound.Id
}

func (s *PptpService) GetDokodemoConfig(inbound *model.Inbound) *xray.InboundConfig {
	port := s.GetTproxyPort(inbound)
	settings := `{"network":"tcp,udp","followRedirect":true}`
	streamSettings := `{"sockopt":{"tproxy":"tproxy","mark":255}}`
	sniffing := `{"enabled":true,"destOverride":["http","tls"]}`

	return &xray.InboundConfig{
		Listen:         json_util.RawMessage(`"0.0.0.0"`),
		Port:           port,
		Protocol:       "dokodemo-door",
		Settings:       json_util.RawMessage(settings),
		StreamSettings: json_util.RawMessage(streamSettings),
		Tag:            inbound.Tag,
		Sniffing:       json_util.RawMessage(sniffing),
	}
}

// hostPath prefixes an absolute deploy path with the test root (if any).
func (s *PptpService) hostPath(p string) string {
	root := s.root
	if root == "" || root == "/" {
		return p
	}
	return filepath.Join(root, p)
}

func (s *PptpService) pptpdConfPath() string  { return s.hostPath("/etc/pptpd.conf") }
func (s *PptpService) pppOptionsPath() string { return s.hostPath("/etc/ppp/pptpd-options") }
func (s *PptpService) chapSecretsPath() string {
	return s.hostPath("/etc/ppp/chap-secrets")
}

// GenerateAllConfigs regenerates the shared pptpd config, PPP options and
// chap-secrets from the database.
func (s *PptpService) GenerateAllConfigs() error {
	inbounds, err := s.GetPptpInbounds()
	if err != nil {
		return err
	}
	if len(inbounds) == 0 {
		return nil
	}
	if err := s.writePptpdConfig(inbounds); err != nil {
		return err
	}
	if err := s.writePPPOptions(inbounds[0]); err != nil {
		return err
	}
	return s.writeChapSecrets(inbounds)
}

func (s *PptpService) writePptpdConfig(inbounds []*model.Inbound) error {
	return s.writeFile(s.pptpdConfPath(), s.buildPptpdConfig(inbounds))
}

// buildPptpdConfig renders /etc/pptpd.conf. One pptpd serves every PPTP inbound,
// so the remoteip pool aggregates all of their ranges.
func (s *PptpService) buildPptpdConfig(inbounds []*model.Inbound) string {
	var b strings.Builder
	b.WriteString("# Auto-generated by vpn-ui PPTP service — do not edit\n")
	fmt.Fprintf(&b, "option %s\n", s.pppOptionsPath())

	localIp := ""
	var groups []string
	for _, inbound := range inbounds {
		settings, err := s.parseSettings(inbound)
		if err != nil {
			logger.Warning("PPTP: skipping inbound", inbound.Id, err)
			continue
		}
		ranges := settings.effectiveRanges()
		if len(ranges) == 0 {
			ranges = []string{defaultRange(s.GetSubnetForInbound(inbound))}
		}
		if localIp == "" {
			localIp = settings.LocalIp
			if start, _, ok := parseRange(ranges[0]); ok {
				localIp = fmt.Sprintf("%d.%d.%d.1", start[0], start[1], start[2])
			}
		}
		for _, r := range ranges {
			if start, end, ok := parseRange(r); ok {
				groups = append(groups, fmt.Sprintf("%d.%d.%d.%d-%d", start[0], start[1], start[2], start[3], end[3]))
			}
		}
	}
	if localIp == "" {
		localIp = "10.1.2.1"
	}
	fmt.Fprintf(&b, "localip %s\n", localIp)
	fmt.Fprintf(&b, "remoteip %s\n", strings.Join(groups, ","))
	return b.String()
}

func (s *PptpService) writePPPOptions(inbound *model.Inbound) error {
	body, err := s.buildPPPOptions(inbound)
	if err != nil {
		return err
	}
	return s.writeFile(s.pppOptionsPath(), body)
}

// buildPPPOptions renders /etc/ppp/pptpd-options. Local chap-secrets replaces the
// RADIUS plugin.
func (s *PptpService) buildPPPOptions(inbound *model.Inbound) (string, error) {
	settings, err := s.parseSettings(inbound)
	if err != nil {
		return "", err
	}
	mtu := settings.Mtu
	if mtu == 0 {
		mtu = 1400
	}
	dns1 := settings.Dns1
	if dns1 == "" {
		dns1 = "8.8.8.8"
	}
	dns2 := settings.Dns2
	if dns2 == "" {
		dns2 = "8.8.4.4"
	}

	var b strings.Builder
	b.WriteString("# Auto-generated by vpn-ui PPTP service — do not edit\n")
	b.WriteString("name pptp\n")
	b.WriteString("refuse-pap\n")
	b.WriteString("refuse-chap\n")
	b.WriteString("require-mschap-v2\n")
	b.WriteString("require-mppe-128\n")
	b.WriteString("noipv6\n")
	fmt.Fprintf(&b, "ms-dns %s\n", dns1)
	fmt.Fprintf(&b, "ms-dns %s\n", dns2)
	b.WriteString("proxyarp\n")
	b.WriteString("nodefaultroute\n")
	b.WriteString("lock\n")
	b.WriteString("nologfd\n")
	b.WriteString("lcp-echo-interval 30\n")
	b.WriteString("lcp-echo-failure 4\n")
	fmt.Fprintf(&b, "mtu %d\n", mtu)
	fmt.Fprintf(&b, "mru %d\n", mtu)
	return b.String(), nil
}

// writeChapSecrets writes one line per enabled account across every PPTP
// inbound. Usernames must be unique across inbounds because the single pptpd
// cannot tell which inbound a username belongs to; duplicates are logged and the
// first account wins.
func (s *PptpService) writeChapSecrets(inbounds []*model.Inbound) error {
	var b strings.Builder
	b.WriteString("# Auto-generated by vpn-ui PPTP service — do not edit\n")
	seen := map[string]bool{}
	for _, inbound := range inbounds {
		settings, err := s.parseSettings(inbound)
		if err != nil {
			continue
		}
		ranges := settings.effectiveRanges()
		if len(ranges) == 0 {
			ranges = []string{defaultRange(s.GetSubnetForInbound(inbound))}
		}
		for i := range settings.Clients {
			client := settings.Clients[i]
			if client.ID == "" || !client.Enable {
				continue
			}
			if err := ValidateVpnUsername(client.ID); err != nil {
				logger.Warningf("PPTP inbound %d: skipping unsafe username %q: %v", inbound.Id, client.ID, err)
				continue
			}
			if seen[client.ID] {
				logger.Warningf("PPTP: duplicate username %q (inbound %d); keeping the first account", client.ID, inbound.Id)
				continue
			}
			ip := pptpAccountIP(ranges, slotOr(client.Slot, i))
			if ip == "" {
				logger.Warningf("PPTP inbound %d: account %q has no address left in the pool", inbound.Id, client.ID)
				continue
			}
			seen[client.ID] = true
			fmt.Fprintf(&b, "%s pptp %s %s\n", client.ID, chapSecretQuote(client.Password), ip)
		}
	}
	return s.writeFileMode(s.chapSecretsPath(), b.String(), 0o600)
}

// pptpAccountIP returns the static address for the slot, walking ranges in order.
func pptpAccountIP(ranges []string, slot int) string {
	if slot < 0 {
		return ""
	}
	for _, r := range ranges {
		start, end, ok := parseRange(r)
		if !ok {
			continue
		}
		capacity := int(end[3]) - int(start[3]) + 1
		if slot < capacity {
			return fmt.Sprintf("%d.%d.%d.%d", start[0], start[1], start[2], int(start[3])+slot)
		}
		slot -= capacity
	}
	return ""
}

// chapSecretQuote quotes a pppd secret containing whitespace or quotes, using
// pppd's double-quote/backslash tokenizer syntax.
func chapSecretQuote(secret string) string {
	if secret == "" {
		return `""`
	}
	if !strings.ContainsAny(secret, " \t\"\\") {
		return secret
	}
	secret = strings.ReplaceAll(secret, `\`, `\\`)
	secret = strings.ReplaceAll(secret, `"`, `\"`)
	return `"` + secret + `"`
}

func (s *PptpService) SetupRouting() error {
	_ = s.runCmd("sysctl", "-w", "net.ipv4.ip_forward=1")
	_ = s.runCmd("modprobe", "nf_conntrack_pptp")
	_ = s.runCmd("modprobe", "ip_gre")
	_ = s.runCmd("modprobe", "ppp_generic")
	_ = s.runCmd("modprobe", "ppp_mppe")
	_ = s.runCmd("modprobe", "nf_tproxy_ipv4")
	ensureVpnPolicyRoute(s.runCmd)
	if s.nftService == nil {
		return nil
	}
	return s.nftService.ApplyNftRules()
}

// RestartServices launches the single pptpd daemon, restarting it only when one
// of its three config files changed so periodic reconciliation leaves live
// sessions alone.
func (s *PptpService) RestartServices() error {
	migrateFromSystemd()
	ensurePppdBundle()

	inbounds, err := s.GetPptpInbounds()
	if err != nil {
		return err
	}
	if len(inbounds) == 0 {
		_ = procMgr.Stop("pptpd")
		pptpAppliedHash.Delete("pptpd")
		return nil
	}

	hash := hashFiles(s.pptpdConfPath(), s.pppOptionsPath(), s.chapSecretsPath())
	if procMgr.IsRunning("pptpd") {
		if prev, ok := pptpAppliedHash.Load("pptpd"); ok && prev == hash {
			return nil
		}
	}
	linkPptpCtrl()
	if err := procMgr.Start("pptpd", daemonBin("pptpd"), pptpdArgs(), pppdEnv(), ""); err != nil {
		logger.Warning("PPTP: failed to start pptpd:", err)
		return err
	}
	pptpAppliedHash.Store("pptpd", hash)
	return nil
}

var pptpAppliedHash sync.Map

func hashFiles(paths ...string) string {
	h := sha256.New()
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			h.Write([]byte("missing:" + path))
			continue
		}
		h.Write(data)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (s *PptpService) StopServices() {
	_ = procMgr.Stop("pptpd")
	pptpAppliedHash.Delete("pptpd")
}

func (s *PptpService) InitPptp() {
	inbounds, err := s.GetPptpInbounds()
	if err != nil || len(inbounds) == 0 {
		return
	}
	logger.Info("PPTP: initializing services for", len(inbounds), "inbound(s)")
	if err := s.GenerateAllConfigs(); err != nil {
		logger.Warning("PPTP: failed to generate configs:", err)
		return
	}
	if err := s.SetupRouting(); err != nil {
		logger.Warning("PPTP: failed to setup routing:", err)
	}
	if err := s.RestartServices(); err != nil {
		logger.Warning("PPTP: failed to restart services:", err)
	}
}

func (s *PptpService) writeFile(path, content string) error {
	return s.writeFileMode(path, content, 0o644)
}

func (s *PptpService) writeFileMode(path, content string, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("failed to create directory %s: %w", dir, err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		return fmt.Errorf("failed to write %s: %w", path, err)
	}
	return nil
}

func (s *PptpService) runCmd(name string, args ...string) error {
	cmd := exec.CommandContext(context.Background(), name, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		logger.Debugf("PPTP: cmd '%s %s' failed: %s %v", name, strings.Join(args, " "), string(output), err)
		return err
	}
	return nil
}
