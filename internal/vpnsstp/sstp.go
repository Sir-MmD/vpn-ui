package vpnsstp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4" //nolint:staticcheck // NT hash is required for MSCHAPv2 compatibility.

	"github.com/mhsanaei/3x-ui/v3/internal/backend"
	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/util/json_util"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

// SstpService manages Microsoft SSTP through accel-ppp: one daemon per inbound,
// its TLS certificate, the per-inbound accel-ppp.conf, the local chap-secrets
// credential file, and the shared nftables/TPROXY path into Xray.
//
// Authentication is local in this phase. vpn-ui used the panel's in-process
// RADIUS server so each device could be pinned to a distinct block IP; the RADIUS
// bridge is not ported yet, so each account is mapped to a pre-computed named
// ippool containing exactly User Limit addresses, and chap-secrets points the
// account at that pool. That preserves per-account address blocks and the device
// cap without RADIUS. The "accept" eviction strategy (disconnect the oldest device
// instead of refusing the new one) still needs RADIUS/accounting and is deferred.
type SstpService struct {
	nftService NftApplier
	configRoot string // overridden in tests; defaults to /etc/vpn-ui-sstp
}

// sstpSettings is the SSTP slice of an inbound's Settings JSON. It copies
// OpenConnect's cert model and the PPP-family addressing fields.
type sstpSettings struct {
	Dns1 string `json:"dns1"`
	Dns2 string `json:"dns2"`
	Mtu  int    `json:"mtu"`

	TlsUseFile      bool   `json:"tlsUseFile"`
	CertificateFile string `json:"certificateFile"`
	KeyFile         string `json:"keyFile"`
	Certificate     string `json:"certificate"`
	Key             string `json:"key"`
	CaCert          string `json:"caCert"`

	ClientToClient    bool         `json:"clientToClient"`
	CrossInbound      bool         `json:"crossInbound"`
	UserLimit         *int         `json:"userLimit"`
	UserLimitStrategy string       `json:"userLimitStrategy"`
	IpRanges          []string     `json:"ipRanges"`
	IpRange           string       `json:"ipRange"`
	LocalIp           string       `json:"localIp"`
	Clients           []sstpClient `json:"clients"`
}

// sstpClient is the minimal client view SSTP needs. The UI posts the full client
// object; unmarshaling into this struct silently drops the extra fields.
type sstpClient struct {
	ID       string `json:"id"`
	Password string `json:"password"`
	Email    string `json:"email"`
	Enable   bool   `json:"enable"`
	Slot     *int   `json:"slot"` // stable address-pool slot; nil = list index
}

// GetSstpInbounds returns every SSTP inbound.
func (s *SstpService) GetSstpInbounds() ([]*model.Inbound, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound
	err := db.Model(model.Inbound{}).Where("protocol = ?", model.SSTP).Find(&inbounds).Error
	return inbounds, err
}

func (s *SstpService) parseSettings(inbound *model.Inbound) (*sstpSettings, error) {
	settings := &sstpSettings{}
	err := json.Unmarshal([]byte(inbound.Settings), settings)
	return settings, err
}

// effectiveRanges returns the configured /24 ranges, seeding from the legacy
// single ipRange field when ipRanges is empty.
func (s *SstpService) effectiveRanges(settings *sstpSettings) []string {
	if len(settings.IpRanges) > 0 {
		return settings.IpRanges
	}
	if settings.IpRange != "" {
		return []string{settings.IpRange}
	}
	return nil
}

// GetSubnetsForInbound returns every /24 prefix the inbound's ranges cover.
func (s *SstpService) GetSubnetsForInbound(inbound *model.Inbound) []string {
	if settings, err := s.parseSettings(inbound); err == nil {
		if subs := subnetsOf(s.effectiveRanges(settings)); len(subs) > 0 {
			return subs
		}
	}
	return []string{fmt.Sprintf("10.%d.%d", protocolBase("sstp"), inbound.Id)}
}

func (s *SstpService) GetSubnetForInbound(inbound *model.Inbound) string {
	return s.GetSubnetsForInbound(inbound)[0]
}

// GetTproxyPort returns the deterministic TPROXY/dokodemo port for the inbound.
func (s *SstpService) GetTproxyPort(inbound *model.Inbound) int {
	return 12300 + inbound.Id
}

// GetDokodemoConfig builds the paired dokodemo-door inbound that captures
// TPROXY-redirected SSTP traffic and feeds it into Xray's routing.
func (s *SstpService) GetDokodemoConfig(inbound *model.Inbound) *xray.InboundConfig {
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

func (s *SstpService) configDir(inboundId int) string {
	root := s.configRoot
	if root == "" {
		root = "/etc/vpn-ui-sstp"
	}
	return fmt.Sprintf("%s/server-%d", root, inboundId)
}

func sstpProcName(inboundId int) string {
	return fmt.Sprintf("sstp-server-%d", inboundId)
}

// sstpCliPort is the loopback control port accel-cmd uses per inbound. It never
// reaches the network.
func sstpCliPort(inbound *model.Inbound) int {
	return 13300 + inbound.Id
}

func (s *SstpService) certPaths(settings *sstpSettings, inboundId int) (certPath, keyPath string) {
	if settings.TlsUseFile && strings.TrimSpace(settings.CertificateFile) != "" && strings.TrimSpace(settings.KeyFile) != "" {
		return strings.TrimSpace(settings.CertificateFile), strings.TrimSpace(settings.KeyFile)
	}
	dir := s.configDir(inboundId)
	return dir + "/server.crt", dir + "/server.key"
}

func (s *SstpService) hasUsableCert(settings *sstpSettings, id int) bool {
	certPath, keyPath := s.certPaths(settings, id)
	if _, err := os.Stat(certPath); err != nil {
		return false
	}
	if _, err := os.Stat(keyPath); err != nil {
		return false
	}
	return true
}

// gatewayIP returns the local (server) end of each ppp link: the first range's
// .1, exactly like PPTP's localip.
func (s *SstpService) gatewayIP(inbound *model.Inbound, settings *sstpSettings) string {
	ranges := s.effectiveRanges(settings)
	if len(ranges) == 0 {
		ranges = []string{defaultRange(s.GetSubnetForInbound(inbound))}
	}
	if start, _, ok := parseRange(ranges[0]); ok {
		return fmt.Sprintf("%d.%d.%d.1", start[0], start[1], start[2])
	}
	if strings.TrimSpace(settings.LocalIp) != "" {
		return strings.TrimSpace(settings.LocalIp)
	}
	return fmt.Sprintf("10.%d.%d.1", protocolBase("sstp"), inbound.Id)
}

// InitSstp initializes SSTP on panel startup.
func (s *SstpService) InitSstp() {
	ensureAccelBundle()
	inbounds, err := s.GetSstpInbounds()
	if err != nil || len(inbounds) == 0 {
		return
	}

	logger.Info("SSTP: initializing services for", len(inbounds), "inbound(s)")

	if err := s.GenerateAllConfigs(); err != nil {
		logger.Warning("SSTP: failed to generate configs:", err)
		return
	}
	if err := s.SetupRouting(); err != nil {
		logger.Warning("SSTP: failed to setup routing:", err)
	}
	if err := s.RestartServices(); err != nil {
		logger.Warning("SSTP: failed to restart services:", err)
	}
}

// ensureAccelBundle extracts the relocatable accel-ppp tree and links its module
// directory, so the bare module names in accel-ppp.conf resolve. No-op on hosts
// that use a distro accel-ppp.
func ensureAccelBundle() {
	if !backend.HasAccelBundle() {
		return
	}
	if err := backend.ExtractAccelBundle(); err != nil {
		logger.Warning("SSTP: failed to extract accel-ppp bundle:", err)
		return
	}
	if err := backend.LinkAccelModuleDir(); err != nil {
		logger.Debug("SSTP: accel-ppp module dir link:", err)
	}
}

// GenerateAllConfigs regenerates every SSTP config, cert file and credential file.
func (s *SstpService) GenerateAllConfigs() error {
	// An inbound created after panel startup has not run InitSstp, so extract the
	// relocatable accel-ppp tree here too; this runs from the reconcile job.
	ensureAccelBundle()
	inbounds, err := s.GetSstpInbounds()
	if err != nil {
		return err
	}
	for _, inbound := range inbounds {
		if err := s.generateServerConfig(inbound); err != nil {
			logger.Warning("SSTP: skipping inbound", inbound.Id, err)
			continue
		}
		if err := s.writeCertFiles(inbound); err != nil {
			logger.Warning("SSTP: cert write failed for inbound", inbound.Id, err)
		}
		if err := s.writeChapSecrets(inbound); err != nil {
			logger.Warning("SSTP: chap-secrets write failed for inbound", inbound.Id, err)
		}
	}
	return nil
}

func (s *SstpService) opensslConfPath(inboundId int) string {
	return fmt.Sprintf("%s/openssl.cnf", s.configDir(inboundId))
}

// sstpOpenSSLConf removes host-imposed TLS floors so legacy Windows SSTP clients
// (TLS 1.0) can still connect. MS-CHAP needs no legacy provider here because MPPE
// is denied for SSTP.
const sstpOpenSSLConf = `# Auto-generated by vpn-ui (SSTP) — do not edit.
openssl_conf = vpnui_init

[vpnui_init]
providers = vpnui_providers
ssl_conf = vpnui_ssl

[vpnui_providers]
default = vpnui_default_sect

[vpnui_default_sect]
activate = 1

[vpnui_ssl]
system_default = vpnui_ssl_defaults

[vpnui_ssl_defaults]
MinProtocol = TLSv1
CipherString = DEFAULT@SECLEVEL=1
`

func (s *SstpService) generateServerConfig(inbound *model.Inbound) error {
	settings, err := s.parseSettings(inbound)
	if err != nil {
		return err
	}

	dir := s.configDir(inbound.Id)
	ownPrepareDir(dir, "sstp")

	conf := applyCoreConfigOverride("sstp", inbound.Id, "accel-ppp.conf",
		s.buildServerConfig(inbound, settings))
	if err := s.writeFile(fmt.Sprintf("%s/accel-ppp.conf", dir), conf); err != nil {
		return err
	}
	return s.writeFile(s.opensslConfPath(inbound.Id), sstpOpenSSLConf)
}

// buildServerConfig returns accel-ppp.conf for one inbound.
func (s *SstpService) buildServerConfig(inbound *model.Inbound, settings *sstpSettings) string {
	id := inbound.Id
	dir := s.configDir(id)
	port := inbound.Port
	if port == 0 {
		port = 443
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

	certPath, keyPath := s.certPaths(settings, id)
	gwIP := s.gatewayIP(inbound, settings)

	var b strings.Builder
	b.WriteString("# Auto-generated by vpn-ui SSTP (accel-ppp) service — do not edit\n\n")

	b.WriteString("[modules]\n")
	if moduleDir := accelModuleDir(); moduleDir != "" {
		// The relocatable bundle keeps its modules off the compiled-in path; point
		// the loader at the extracted tree explicitly.
		fmt.Fprintf(&b, "path=%s\n", moduleDir)
	}
	b.WriteString("log_file\n")
	b.WriteString("sstp\n")
	b.WriteString("auth_mschap_v2\n")
	b.WriteString("auth_mschap_v1\n")
	b.WriteString("auth_pap\n")
	b.WriteString("chap-secrets\n")
	b.WriteString("ippool\n\n")

	b.WriteString("[core]\n")
	b.WriteString("thread-count=4\n\n")

	b.WriteString("[log]\n")
	fmt.Fprintf(&b, "log-file=%s/accel.log\n", dir)
	b.WriteString("level=3\n\n")

	b.WriteString("[sstp]\n")
	b.WriteString("verbose=1\n")
	b.WriteString("accept=ssl\n")
	fmt.Fprintf(&b, "ssl-pemfile=%s\n", certPath)
	fmt.Fprintf(&b, "ssl-keyfile=%s\n", keyPath)
	b.WriteString("ssl-protocol=tls1,tls1.1,tls1.2,tls1.3\n")
	b.WriteString("ssl-ciphers=DEFAULT@SECLEVEL=1\n")
	fmt.Fprintf(&b, "port=%d\n", port)
	fmt.Fprintf(&b, "ppp-max-mtu=%d\n\n", mtu)

	b.WriteString("[ppp]\n")
	b.WriteString("verbose=1\n")
	fmt.Fprintf(&b, "mtu=%d\n", mtu)
	fmt.Fprintf(&b, "mru=%d\n", mtu)
	b.WriteString("mppe=deny\n")
	b.WriteString("ipv4=require\n")
	b.WriteString("lcp-echo-interval=30\n")
	b.WriteString("lcp-echo-failure=3\n\n")

	b.WriteString("[dns]\n")
	fmt.Fprintf(&b, "dns1=%s\n", dns1)
	if dns2 != "" {
		fmt.Fprintf(&b, "dns2=%s\n", dns2)
	}
	b.WriteString("\n")

	b.WriteString("[client-ip-range]\n")
	b.WriteString("0.0.0.0/0\n\n")

	// Local MSCHAPv2 provider. The secret column carries the uppercase/lowercase
	// hex NT hash of the password because encrypted=1 parses it into raw bytes,
	// which is what auth_mschap_v2 compares against the client response.
	b.WriteString("[chap-secrets]\n")
	fmt.Fprintf(&b, "gw-ip-address=%s\n", gwIP)
	fmt.Fprintf(&b, "chap-secrets=%s/chap-secrets\n", dir)
	b.WriteString("encrypted=1\n\n")

	// One named pool per account, sized exactly to User Limit. chap-secrets points
	// each account at its pool, so a (K+1)-th device has no address to receive and
	// the connection fails. This is the local stand-in for RADIUS Framed-IP
	// allocation and its device cap.
	b.WriteString("[ip-pool]\n")
	fmt.Fprintf(&b, "gw-ip-address=%s\n", gwIP)
	for _, pool := range s.sstpAccountPools(inbound, settings) {
		if len(pool.IPs) == 0 {
			continue
		}
		start, end := pool.IPs[0], pool.IPs[len(pool.IPs)-1]
		fmt.Fprintf(&b, "%s-%s,name=%s\n", start, lastOctet(end), pool.Name)
	}
	b.WriteString("\n")

	b.WriteString("[cli]\n")
	fmt.Fprintf(&b, "tcp=127.0.0.1:%d\n", sstpCliPort(inbound))

	return b.String()
}

// accelModuleDir returns the extracted bundle module directory when present.
func accelModuleDir() string {
	p := backend.AccelBundleRoot + "/lib/accel-ppp"
	if st, err := os.Stat(p); err == nil && st.IsDir() {
		return p
	}
	return ""
}

// sstpPool is one account's named ippool block.
type sstpPool struct {
	Username string
	Name     string
	IPs      []string
}

// sstpAccountPools maps every enabled client to a named block of K addresses.
// Blocks never cross a configured range. Disabled clients still consume their
// stable slot but produce no pool.
func (s *SstpService) sstpAccountPools(inbound *model.Inbound, settings *sstpSettings) []sstpPool {
	k := effectiveUserLimit(settings.UserLimit)
	ranges := s.sstpEffectiveRangesForPools(inbound, settings)

	bySlot := map[int][]string{}
	var order []int
	for i := range settings.Clients {
		client := settings.Clients[i]
		if client.ID == "" || !client.Enable {
			continue
		}
		slot := slotOr(client.Slot, i)
		if _, seen := bySlot[slot]; seen {
			logger.Warningf("SSTP inbound %d: duplicate address slot %d for %q — skipping", inbound.Id, slot, client.ID)
			continue
		}
		bySlot[slot] = nil
		order = append(order, slot)
	}

	// Allocate blocks in slot order so two clients can never share addresses.
	sorted := append([]int(nil), order...)
	sortInts(sorted)
	ipsBySlot := map[int][]string{}
	for _, slot := range sorted {
		ipsBySlot[slot] = sstpAccountIPs(ranges, slot, k)
	}

	pools := make([]sstpPool, 0, len(order))
	for i := range settings.Clients {
		client := settings.Clients[i]
		if client.ID == "" || !client.Enable {
			continue
		}
		slot := slotOr(client.Slot, i)
		ips, ok := ipsBySlot[slot]
		if !ok {
			continue
		}
		pools = append(pools, sstpPool{
			Username: client.ID,
			Name:     fmt.Sprintf("acct%d", slot+1),
			IPs:      ips,
		})
	}
	return pools
}

func (s *SstpService) sstpEffectiveRangesForPools(inbound *model.Inbound, settings *sstpSettings) []string {
	if ranges := s.effectiveRanges(settings); len(ranges) > 0 {
		return ranges
	}
	return []string{defaultRange(s.GetSubnetForInbound(inbound))}
}

// sstpAccountIPs returns K consecutive addresses for the account at slot, walking
// the configured ranges in order. A block never crosses a range boundary, so a
// named ippool is always one contiguous line. Returns nil past capacity.
func sstpAccountIPs(ranges []string, slot, k int) []string {
	if k < 1 {
		k = 1
	}
	if slot < 0 {
		return nil
	}
	for _, r := range ranges {
		start, end, ok := parseRange(r)
		if !ok {
			continue
		}
		capacity := int(end[3]) - int(start[3]) + 1
		blocks := capacity / k
		if slot >= blocks {
			slot -= blocks
			continue
		}
		base := int(start[3]) + slot*k
		out := make([]string, 0, k)
		for d := 0; d < k; d++ {
			out = append(out, fmt.Sprintf("%d.%d.%d.%d", start[0], start[1], start[2], base+d))
		}
		return out
	}
	return nil
}

func lastOctet(ip string) string {
	if i := strings.LastIndexByte(ip, '.'); i >= 0 {
		return ip[i+1:]
	}
	return ip
}

func sortInts(v []int) {
	for i := 1; i < len(v); i++ {
		for j := i; j > 0 && v[j] < v[j-1]; j-- {
			v[j], v[j-1] = v[j-1], v[j]
		}
	}
}

// writeChapSecrets writes the local credential file. Each enabled account maps
// to its named pool; the secret is the NT hash as 32 hex characters (encrypted=1).
func (s *SstpService) writeChapSecrets(inbound *model.Inbound) error {
	settings, err := s.parseSettings(inbound)
	if err != nil {
		return err
	}
	pools := s.sstpAccountPools(inbound, settings)
	poolByUser := make(map[string]string, len(pools))
	for _, pool := range pools {
		poolByUser[pool.Username] = pool.Name
	}

	var b strings.Builder
	b.WriteString("# Auto-generated by vpn-ui SSTP — do not edit\n")
	for i := range settings.Clients {
		client := settings.Clients[i]
		if client.ID == "" || !client.Enable {
			continue
		}
		if err := ValidateVpnUsername(client.ID); err != nil {
			logger.Warningf("SSTP inbound %d: skipping unsafe username %q: %v", inbound.Id, client.ID, err)
			continue
		}
		pool, ok := poolByUser[client.ID]
		if !ok || pool == "" {
			logger.Warningf("SSTP inbound %d: account %q has no address block; skipping", inbound.Id, client.ID)
			continue
		}
		fmt.Fprintf(&b, "%s * %s %s\n", client.ID, ntHashHex(client.Password), pool)
	}
	return s.writeFileMode(filepath.Join(s.configDir(inbound.Id), "chap-secrets"), b.String(), 0o600)
}

// ntHashHex is the NT hash used by MSCHAPv2: MD4 over the UTF-16LE password,
// hex-encoded (32 characters).
func ntHashHex(password string) string {
	u16 := utf16.Encode([]rune(password))
	raw := make([]byte, len(u16)*2)
	for i, v := range u16 {
		raw[i*2] = byte(v)
		raw[i*2+1] = byte(v >> 8)
	}
	h := md4.New()
	_, _ = h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}

func (s *SstpService) writeCertFiles(inbound *model.Inbound) error {
	settings, err := s.parseSettings(inbound)
	if err != nil {
		return err
	}
	if settings.TlsUseFile {
		return nil
	}

	dir := s.configDir(inbound.Id)
	ownPrepareDir(dir, "sstp")

	if strings.TrimSpace(settings.Certificate) != "" {
		if err := s.writeFile(dir+"/server.crt", settings.Certificate); err != nil {
			return err
		}
	}
	if strings.TrimSpace(settings.Key) != "" {
		if err := s.writeFileMode(dir+"/server.key", settings.Key, 0o600); err != nil {
			return err
		}
	}
	if strings.TrimSpace(settings.CaCert) != "" {
		if err := s.writeFile(dir+"/ca.crt", settings.CaCert); err != nil {
			return err
		}
	}
	return nil
}

// SetupRouting prepares the host so SSTP client traffic is TPROXY-redirected into
// Xray instead of NAT'd to the internet.
func (s *SstpService) SetupRouting() error {
	_ = s.runCmd("sysctl", "-w", "net.ipv4.ip_forward=1")
	_ = s.runCmd("modprobe", "ppp_generic")
	_ = s.runCmd("modprobe", "nf_tproxy_ipv4")
	ensureVpnPolicyRoute(s.runCmd)
	if s.nftService == nil {
		return nil
	}
	return s.nftService.ApplyNftRules()
}

// RestartServices launches or stops one accel-pppd per inbound. A daemon is only
// restarted when its config changed, so the periodic reconcile does not drop live
// sessions every 10 seconds.
func (s *SstpService) RestartServices() error {
	migrateFromSystemd()

	inbounds, err := s.GetSstpInbounds()
	if err != nil {
		return err
	}

	bin := accelBin("accel-pppd")
	desired := map[string]bool{}

	for _, inbound := range inbounds {
		if !inbound.Enable {
			continue
		}
		settings, err := s.parseSettings(inbound)
		if err != nil {
			logger.Warning("SSTP: skipping inbound", inbound.Id, err)
			continue
		}
		if !s.hasUsableCert(settings, inbound.Id) {
			logger.Warning("SSTP: inbound", inbound.Id, "has no TLS cert yet — generate a self-signed cert or set a cert path")
			continue
		}
		dir := s.configDir(inbound.Id)
		name := sstpProcName(inbound.Id)
		desired[name] = true
		confPath := fmt.Sprintf("%s/accel-ppp.conf", dir)
		hash := fileHash(confPath)
		if procMgr.IsRunning(name) {
			if prev, ok := sstpAppliedConfig.Load(name); ok && prev == hash {
				continue
			}
		}
		args := []string{"-c", confPath}
		env := []string{"OPENSSL_CONF=" + s.opensslConfPath(inbound.Id)}
		if err := procMgr.Start(name, bin, args, env, dir); err != nil {
			logger.Warning("SSTP: failed to start", name, err)
			continue
		}
		sstpAppliedConfig.Store(name, hash)
	}

	for _, name := range procMgr.namesWithPrefix("sstp-server-") {
		if !desired[name] {
			_ = procMgr.Stop(name)
			sstpAppliedConfig.Delete(name)
		}
	}
	return nil
}

var sstpAppliedConfig sync.Map

func fileHash(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (s *SstpService) StopServices() error {
	procMgr.StopByPrefix("sstp-server-")
	for _, name := range procMgr.namesWithPrefix("sstp-server-") {
		sstpAppliedConfig.Delete(name)
	}
	return nil
}

func (s *SstpService) accelCmd(inbound *model.Inbound, args ...string) error {
	full := append([]string{"-H", "127.0.0.1", "-p", strconv.Itoa(sstpCliPort(inbound))}, args...)
	return s.runCmd(accelBin("accel-cmd"), full...)
}

// KillClientIP force-disconnects the accel-ppp session holding tunnel IP ip.
func (s *SstpService) KillClientIP(inbound *model.Inbound, ip string) error {
	if strings.TrimSpace(ip) == "" {
		return nil
	}
	return s.accelCmd(inbound, "terminate", "ip", ip)
}

func (s *SstpService) killClientUser(inbound *model.Inbound, username string) {
	if strings.TrimSpace(username) == "" {
		return
	}
	_ = s.accelCmd(inbound, "terminate", "username", username)
}

// KillDisabledSessions disconnects active sessions whose client is disabled.
func (s *SstpService) KillDisabledSessions() {
	inbounds, err := s.GetSstpInbounds()
	if err != nil {
		return
	}
	disabledEmails := s.getDisabledEmails()
	for _, inbound := range inbounds {
		settings, err := s.parseSettings(inbound)
		if err != nil {
			continue
		}
		for _, client := range settings.Clients {
			if !client.Enable || disabledEmails[client.Email] {
				s.killClientUser(inbound, client.ID)
			}
		}
	}
}

// DisableClients disconnects the given client emails' active sessions.
func (s *SstpService) DisableClients(emails []string) {
	if len(emails) == 0 {
		return
	}
	emailSet := make(map[string]bool, len(emails))
	for _, e := range emails {
		emailSet[e] = true
	}
	inbounds, err := s.GetSstpInbounds()
	if err != nil {
		return
	}
	for _, inbound := range inbounds {
		settings, err := s.parseSettings(inbound)
		if err != nil {
			continue
		}
		for _, client := range settings.Clients {
			if emailSet[client.Email] {
				s.killClientUser(inbound, client.ID)
			}
		}
	}
}

func (s *SstpService) getDisabledEmails() map[string]bool {
	return disabledClientEmails()
}

// GenerateSelfSignedCert generates a server certificate + key for SSTP.
func (s *SstpService) GenerateSelfSignedCert(serverAddr string) (string, string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("failed to generate server key: %w", err)
	}

	host := strings.TrimSpace(serverAddr)
	if host == "" {
		host = s.getServerIP()
	}
	cn := host
	if cn == "" {
		cn = "vpn-ui SSTP Server"
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			Organization: []string{"vpn-ui"},
			CommonName:   cn,
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if host != "" {
		template.DNSNames = []string{host}
		if ip := net.ParseIP(host); ip != nil {
			template.IPAddresses = []net.IP{ip}
		}
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		return "", "", fmt.Errorf("failed to create server cert: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, _ := x509.MarshalECPrivateKey(priv)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	return string(certPEM), string(keyPEM), nil
}

func (s *SstpService) getServerIP() string {
	output, err := exec.CommandContext(context.Background(), "ip", "-4", "route", "get", "1.1.1.1").Output()
	if err == nil {
		parts := strings.Fields(string(output))
		for i, p := range parts {
			if p == "src" && i+1 < len(parts) {
				return parts[i+1]
			}
		}
	}
	return ""
}

func (s *SstpService) writeFile(path, content string) error {
	return s.writeFileMode(path, content, 0o644)
}

func (s *SstpService) writeFileMode(path, content string, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("failed to create directory %s: %w", dir, err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		return fmt.Errorf("failed to write %s: %w", path, err)
	}
	return nil
}

func (s *SstpService) runCmd(name string, args ...string) error {
	cmd := exec.CommandContext(context.Background(), name, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		logger.Debugf("SSTP: cmd '%s %s' failed: %s %v", name, strings.Join(args, " "), string(output), err)
		return err
	}
	return nil
}
