package vpnl2tp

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
	"github.com/mhsanaei/3x-ui/v3/internal/vpncharon"
	"github.com/mhsanaei/3x-ui/v3/internal/vpnpppauth"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

// L2tpService manages xl2tpd, its shared PPP options, the shared pppd
// chap-secrets file and the optional libreswan IPsec transport.
//
// Authentication is local in this phase, like PPTP: one static address per
// enabled account. Multi-device User Limit allocation and accounting arrive with
// the RADIUS bridge.
type L2tpService struct {
	nftService NftApplier
	root       string // filesystem prefix overridden in tests; "" means /
}

type l2tpSettings struct {
	IpsecEnable       bool         `json:"ipsecEnable"`
	IpsecPsk          string       `json:"ipsecPsk"`
	AllowRaw          bool         `json:"allowRaw"`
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
	Clients           []l2tpClient `json:"clients"`
}

type l2tpClient struct {
	ID       string `json:"id"`
	Password string `json:"password"`
	Email    string `json:"email"`
	Enable   bool   `json:"enable"`
	Slot     *int   `json:"slot"`
}

func (s *L2tpService) GetL2tpInbounds() ([]*model.Inbound, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound
	err := db.Model(model.Inbound{}).Where("protocol = ?", model.L2TP).Find(&inbounds).Error
	return inbounds, err
}

func (s *L2tpService) parseSettings(inbound *model.Inbound) (*l2tpSettings, error) {
	settings := &l2tpSettings{}
	if err := json.Unmarshal([]byte(inbound.Settings), settings); err != nil {
		return nil, fmt.Errorf("failed to parse L2TP settings for inbound %d: %w", inbound.Id, err)
	}
	return settings, nil
}

func (o *l2tpSettings) effectiveRanges() []string {
	if len(o.IpRanges) > 0 {
		return o.IpRanges
	}
	if o.IpRange != "" {
		return []string{o.IpRange}
	}
	return nil
}

func (s *L2tpService) GetSubnetsForInbound(inbound *model.Inbound) []string {
	if settings, err := s.parseSettings(inbound); err == nil {
		if subs := subnetsOf(settings.effectiveRanges()); len(subs) > 0 {
			return subs
		}
	}
	return []string{fmt.Sprintf("10.%d.%d", protocolBase("l2tp"), inbound.Id)}
}

func (s *L2tpService) GetSubnetForInbound(inbound *model.Inbound) string {
	return s.GetSubnetsForInbound(inbound)[0]
}

func (s *L2tpService) GetTproxyPort(inbound *model.Inbound) int {
	return 12300 + inbound.Id
}

func (s *L2tpService) GetDokodemoConfig(inbound *model.Inbound) *xray.InboundConfig {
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

func (s *L2tpService) hostPath(p string) string {
	root := s.root
	if root == "" || root == "/" {
		return p
	}
	return filepath.Join(root, p)
}

func (s *L2tpService) xl2tpdConfPath() string   { return s.hostPath("/etc/xl2tpd/xl2tpd.conf") }
func (s *L2tpService) pppOptionsPath() string   { return s.hostPath("/etc/ppp/options.xl2tpd") }
func (s *L2tpService) ipsecConfPath() string    { return s.hostPath("/etc/ipsec.conf") }
func (s *L2tpService) ipsecSecretsPath() string { return s.hostPath("/etc/ipsec.secrets") }

// GenerateAllConfigs regenerates xl2tpd, the shared PPP options and the merged
// chap-secrets file, then the IPsec files when any inbound asks for IPsec.
func (s *L2tpService) GenerateAllConfigs() error {
	inbounds, err := s.GetL2tpInbounds()
	if err != nil {
		return err
	}
	if len(inbounds) == 0 {
		return nil
	}
	if err := s.writeXl2tpdConfig(inbounds); err != nil {
		return err
	}
	if err := s.writePPPOptions(inbounds[0]); err != nil {
		return err
	}
	if err := vpnpppauth.Write(); err != nil {
		return err
	}
	if vpncharon.Available() {
		return s.writeL2tpSwanctl(inbounds)
	}
	return s.GenerateIPsecConfig(inbounds)
}

func (s *L2tpService) writeXl2tpdConfig(inbounds []*model.Inbound) error {
	return s.writeFile(s.xl2tpdConfPath(), s.buildXl2tpdConfig(inbounds))
}

func (s *L2tpService) buildXl2tpdConfig(inbounds []*model.Inbound) string {
	var b strings.Builder
	b.WriteString("# Auto-generated by vpn-ui L2TP service — do not edit\n")
	b.WriteString("[global]\n")
	b.WriteString("port = 1701\n\n")
	b.WriteString("[lns default]\n")

	localIp := ""
	for _, inbound := range inbounds {
		settings, err := s.parseSettings(inbound)
		if err != nil {
			logger.Warning("L2TP: skipping inbound", inbound.Id, err)
			continue
		}
		ranges := settings.effectiveRanges()
		if len(ranges) == 0 {
			ranges = []string{defaultRange(s.GetSubnetForInbound(inbound))}
		}
		for _, r := range ranges {
			fmt.Fprintf(&b, "ip range = %s\n", r)
		}
		if localIp == "" {
			localIp = settings.LocalIp
			if start, _, ok := parseRange(ranges[0]); ok {
				localIp = fmt.Sprintf("%d.%d.%d.1", start[0], start[1], start[2])
			}
		}
	}
	if localIp == "" {
		localIp = "10.0.2.1"
	}
	fmt.Fprintf(&b, "local ip = %s\n", localIp)
	b.WriteString("require authentication = yes\n")
	b.WriteString("name = l2tp\n")
	fmt.Fprintf(&b, "pppoptfile = %s\n", s.pppOptionsPath())
	b.WriteString("length bit = yes\n")
	b.WriteString("flow bit = yes\n\n")
	return b.String()
}

func (s *L2tpService) writePPPOptions(inbound *model.Inbound) error {
	body, err := s.buildPPPOptions(inbound)
	if err != nil {
		return err
	}
	return s.writeFile(s.pppOptionsPath(), body)
}

func (s *L2tpService) buildPPPOptions(inbound *model.Inbound) (string, error) {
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
	b.WriteString("# Auto-generated by vpn-ui L2TP service — do not edit\n")
	b.WriteString("name l2tp\n")
	b.WriteString("refuse-pap\n")
	b.WriteString("refuse-chap\n")
	b.WriteString("require-mschap-v2\n")
	b.WriteString("ipcp-accept-local\n")
	b.WriteString("ipcp-accept-remote\n")
	b.WriteString("noccp\n")
	b.WriteString("noipv6\n")
	fmt.Fprintf(&b, "ms-dns %s\n", dns1)
	fmt.Fprintf(&b, "ms-dns %s\n", dns2)
	b.WriteString("proxyarp\n")
	b.WriteString("lcp-echo-interval 30\n")
	b.WriteString("lcp-echo-failure 4\n")
	b.WriteString("connect-delay 5000\n")
	fmt.Fprintf(&b, "mtu %d\n", mtu)
	fmt.Fprintf(&b, "mru %d\n", mtu)
	b.WriteString("nodefaultroute\n")
	return b.String(), nil
}

// needIPsec reports whether any enabled inbound asks for IPsec and has a PSK.
func (s *L2tpService) needIPsec(inbounds []*model.Inbound) bool {
	for _, inbound := range inbounds {
		if !inbound.Enable {
			continue
		}
		if settings, err := s.parseSettings(inbound); err == nil && settings.IpsecEnable && settings.IpsecPsk != "" {
			return true
		}
	}
	return false
}

// rawL2tpBlocked reports whether at least one IPsec-protected inbound refuses
// plain L2TP, which requires the nft input filter.
func (s *L2tpService) rawL2tpBlocked(inbounds []*model.Inbound) bool {
	for _, inbound := range inbounds {
		if !inbound.Enable {
			continue
		}
		if settings, err := s.parseSettings(inbound); err == nil && settings.IpsecEnable && !settings.AllowRaw {
			return true
		}
	}
	return false
}

func (s *L2tpService) SetupRouting() error {
	_ = s.runCmd("sysctl", "-w", "net.ipv4.ip_forward=1")
	_ = s.runCmd("modprobe", "l2tp_ppp")
	_ = s.runCmd("modprobe", "ppp_generic")
	_ = s.runCmd("modprobe", "af_key")
	_ = s.runCmd("modprobe", "nf_tproxy_ipv4")
	ensureVpnPolicyRoute(s.runCmd)
	if s.nftService == nil {
		return nil
	}
	return s.nftService.ApplyNftRules()
}

// RestartServices starts xl2tpd and syncs the IPsec layer. Each is restarted
// only when its config changed.
func (s *L2tpService) RestartServices() error {
	migrateFromSystemd()
	ensurePppdBundle()

	inbounds, err := s.GetL2tpInbounds()
	if err != nil {
		return err
	}
	if len(inbounds) == 0 {
		_ = procMgr.Stop("xl2tpd")
		l2tpAppliedHash.Delete("xl2tpd")
		s.stopIPsec()
		return nil
	}

	_ = os.MkdirAll(s.hostPath("/var/run/xl2tpd"), 0o755)
	hash := hashFiles(s.xl2tpdConfPath(), s.pppOptionsPath(), s.hostPath("/etc/ppp/chap-secrets"))
	if !procMgr.IsRunning("xl2tpd") || !hashEqual("xl2tpd", hash) {
		if err := procMgr.Start("xl2tpd", daemonBin("xl2tpd"), []string{"-D"}, pppdEnv(), ""); err != nil {
			logger.Warning("L2TP: failed to start xl2tpd:", err)
		} else {
			l2tpAppliedHash.Store("xl2tpd", hash)
		}
	}

	if s.needIPsec(inbounds) {
		if err := s.applyIPsec(inbounds); err != nil {
			logger.Warning("L2TP: failed to apply IPsec:", err)
		}
	} else {
		s.stopIPsec()
	}
	return nil
}

var l2tpAppliedHash sync.Map

func hashEqual(name, hash string) bool {
	prev, ok := l2tpAppliedHash.Load(name)
	return ok && prev == hash
}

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

func (s *L2tpService) StopServices() {
	_ = procMgr.Stop("xl2tpd")
	l2tpAppliedHash.Delete("xl2tpd")
	s.stopIPsec()
}

func (s *L2tpService) InitL2tp() {
	inbounds, err := s.GetL2tpInbounds()
	if err != nil || len(inbounds) == 0 {
		return
	}
	logger.Info("L2TP: initializing services for", len(inbounds), "inbound(s)")
	if err := s.GenerateAllConfigs(); err != nil {
		logger.Warning("L2TP: failed to generate configs:", err)
		return
	}
	if err := s.SetupRouting(); err != nil {
		logger.Warning("L2TP: failed to setup routing:", err)
	}
	if err := s.RestartServices(); err != nil {
		logger.Warning("L2TP: failed to restart services:", err)
	}
}

func (s *L2tpService) writeFile(path, content string) error {
	return s.writeFileMode(path, content, 0o644)
}

func (s *L2tpService) writeFileMode(path, content string, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("failed to create directory %s: %w", dir, err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		return fmt.Errorf("failed to write %s: %w", path, err)
	}
	return nil
}

func (s *L2tpService) runCmd(name string, args ...string) error {
	cmd := exec.CommandContext(context.Background(), name, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		logger.Debugf("L2TP: cmd '%s %s' failed: %s %v", name, strings.Join(args, " "), string(output), err)
		return err
	}
	return nil
}
