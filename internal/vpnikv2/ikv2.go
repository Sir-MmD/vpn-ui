package vpnikv2

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/util/json_util"
	"github.com/mhsanaei/3x-ui/v3/internal/vpncharon"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

// Ikev2Service manages IKEv2 through the shared strongSwan charon. Each inbound
// becomes one swanctl connection; authentication is local in this phase:
// eap-mschapv2 credentials come from eap-<identity> secrets, PSK from a
// connection secret, and eap-tls trusts the inbound CA. The RADIUS bridge later
// adds per-account Framed-IP and accounting.
type Ikev2Service struct {
	nftService NftApplier
	root       string // config/dir prefix overridden in tests; "" means /
}

type ikev2Settings struct {
	Dns1 string `json:"dns1"`
	Dns2 string `json:"dns2"`
	Mtu  int    `json:"mtu"`

	AuthMode   string `json:"authMode"`
	Psk        string `json:"psk"`
	ServerAddr string `json:"serverAddr"`

	TlsUseFile      bool   `json:"tlsUseFile"`
	CertificateFile string `json:"certificateFile"`
	KeyFile         string `json:"keyFile"`
	Certificate     string `json:"certificate"`
	Key             string `json:"key"`
	CaCert          string `json:"caCert"`

	ClientToClient    bool          `json:"clientToClient"`
	CrossInbound      bool          `json:"crossInbound"`
	UserLimit         *int          `json:"userLimit"`
	UserLimitStrategy string        `json:"userLimitStrategy"`
	IpRanges          []string      `json:"ipRanges"`
	Clients           []ikev2Client `json:"clients"`
}

type ikev2Client struct {
	ID       string `json:"id"`
	Password string `json:"password"`
	Email    string `json:"email"`
	Enable   bool   `json:"enable"`
	Slot     *int   `json:"slot"`
}

func (s *Ikev2Service) GetIkev2Inbounds() ([]*model.Inbound, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound
	err := db.Model(model.Inbound{}).Where("protocol = ?", model.IKEv2).Find(&inbounds).Error
	return inbounds, err
}

func (s *Ikev2Service) parseSettings(inbound *model.Inbound) (*ikev2Settings, error) {
	settings := &ikev2Settings{}
	err := json.Unmarshal([]byte(inbound.Settings), settings)
	return settings, err
}

func (o *ikev2Settings) authMode() string {
	switch strings.TrimSpace(o.AuthMode) {
	case "psk":
		return "psk"
	case "eap-tls":
		return "eap-tls"
	default:
		return "eap-mschapv2"
	}
}

func (s *Ikev2Service) effectiveRanges(inbound *model.Inbound, settings *ikev2Settings) []string {
	if len(settings.IpRanges) > 0 {
		return settings.IpRanges
	}
	return []string{defaultRange(fmt.Sprintf("10.%d.%d", protocolBase("ikev2"), inbound.Id))}
}

func (s *Ikev2Service) GetSubnetsForInbound(inbound *model.Inbound) []string {
	settings, err := s.parseSettings(inbound)
	if err != nil {
		settings = &ikev2Settings{}
	}
	return subnetsOf(s.effectiveRanges(inbound, settings))
}

func (s *Ikev2Service) GetTproxyPort(inbound *model.Inbound) int {
	return 12300 + inbound.Id
}

func (s *Ikev2Service) GetDokodemoConfig(inbound *model.Inbound) *xray.InboundConfig {
	port := s.GetTproxyPort(inbound)
	return &xray.InboundConfig{
		Listen:         json_util.RawMessage(`"0.0.0.0"`),
		Port:           port,
		Protocol:       "dokodemo-door",
		Settings:       json_util.RawMessage(`{"network":"tcp,udp","followRedirect":true}`),
		StreamSettings: json_util.RawMessage(`{"sockopt":{"tproxy":"tproxy","mark":255}}`),
		Tag:            inbound.Tag,
		Sniffing:       json_util.RawMessage(`{"enabled":true,"destOverride":["http","tls"]}`),
	}
}

func (s *Ikev2Service) hostPath(p string) string {
	if s.root == "" || s.root == "/" {
		return p
	}
	return filepath.Join(s.root, p)
}

func (s *Ikev2Service) certBaseName(id int) string { return fmt.Sprintf("ikev2-%d", id) }

func (s *Ikev2Service) certPaths(inbound *model.Inbound, settings *ikev2Settings) (certPath, keyPath string) {
	base := s.certBaseName(inbound.Id)
	if settings.TlsUseFile && strings.TrimSpace(settings.CertificateFile) != "" && strings.TrimSpace(settings.KeyFile) != "" {
		return strings.TrimSpace(settings.CertificateFile), strings.TrimSpace(settings.KeyFile)
	}
	return s.hostPath(vpncharon.X509Dir + "/" + base + "-server.pem"),
		s.hostPath(vpncharon.PrivateDir + "/" + base + "-server.key")
}

func (s *Ikev2Service) hasUsableCert(inbound *model.Inbound, settings *ikev2Settings) bool {
	certPath, keyPath := s.certPaths(inbound, settings)
	if _, err := os.Stat(certPath); err != nil {
		return false
	}
	_, err := os.Stat(keyPath)
	return err == nil
}

// GenerateAllConfigs rewrites every IKEv2 connection and credential file.
func (s *Ikev2Service) GenerateAllConfigs() error {
	inbounds, err := s.GetIkev2Inbounds()
	if err != nil {
		return err
	}
	// Remove old per-inbound conn files so deleted inbounds stop being served.
	if entries, err := os.ReadDir(s.hostPath(vpncharon.ConfDir)); err == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "ikev2-") && strings.HasSuffix(e.Name(), ".conf") {
				_ = os.Remove(filepath.Join(s.hostPath(vpncharon.ConfDir), e.Name()))
			}
		}
	}
	for _, inbound := range inbounds {
		if !inbound.Enable {
			continue
		}
		settings, err := s.parseSettings(inbound)
		if err != nil {
			logger.Warning("IKEv2: skipping inbound", inbound.Id, err)
			continue
		}
		if settings.authMode() != "psk" {
			if err := s.writeCertFiles(inbound, settings); err != nil {
				logger.Warning("IKEv2: cert write failed for inbound", inbound.Id, err)
				continue
			}
			if !s.hasUsableCert(inbound, settings) {
				logger.Warning("IKEv2: inbound", inbound.Id, "has no usable server certificate")
				continue
			}
		}
		if err := s.writeConnConf(inbound, settings); err != nil {
			logger.Warning("IKEv2: conn config write failed for inbound", inbound.Id, err)
		}
	}
	return nil
}

func (s *Ikev2Service) writeConnConf(inbound *model.Inbound, settings *ikev2Settings) error {
	base := s.certBaseName(inbound.Id)
	body := applyCoreConfigOverride("ikev2", inbound.Id, base+".conf", s.buildConnConf(inbound, settings))
	if s.root != "" && s.root != "/" {
		path := s.hostPath(vpncharon.ConfDir)
		if err := os.MkdirAll(path, 0o755); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(path, base+".conf"), []byte(body), 0o600)
	}
	return vpncharon.WriteFile(base+".conf", body)
}

// buildConnConf renders one swanctl connection, its pool and its local
// credentials.
func (s *Ikev2Service) buildConnConf(inbound *model.Inbound, settings *ikev2Settings) string {
	base := s.certBaseName(inbound.Id)
	mode := settings.authMode()
	id := s.serverID(settings)

	var b strings.Builder
	b.WriteString("# Auto-generated by vpn-ui IKEv2 service — do not edit\n")
	b.WriteString("connections {\n")
	fmt.Fprintf(&b, "    %s {\n", base)
	b.WriteString("        version = 2\n")
	b.WriteString("        unique = never\n")
	fmt.Fprintf(&b, "        pools = %s-pool\n", base)
	b.WriteString("        rekey_time = 4h\n")
	b.WriteString("        proposals = aes256-sha256-modp2048,aes256gcm16-prfsha256-ecp256,aes256gcm16-prfsha256-modp1024,aes256-sha256-modp1024,aes128-sha256-modp1024,aes256-sha1-modp1024,default\n")
	b.WriteString("        send_cert = always\n")
	b.WriteString("        fragmentation = yes\n")
	b.WriteString("        dpd_delay = 300s\n")
	switch mode {
	case "psk":
		b.WriteString("        local {\n            auth = psk\n        }\n")
		b.WriteString("        remote {\n            auth = psk\n        }\n")
	case "eap-tls":
		b.WriteString("        local {\n            auth = pubkey\n")
		fmt.Fprintf(&b, "            certs = %s-server.pem\n", base)
		fmt.Fprintf(&b, "            id = %s\n        }\n", id)
		b.WriteString("        remote {\n            auth = eap-tls\n            eap_id = %any\n        }\n")
	default:
		b.WriteString("        local {\n            auth = pubkey\n")
		fmt.Fprintf(&b, "            certs = %s-server.pem\n", base)
		fmt.Fprintf(&b, "            id = %s\n        }\n", id)
		b.WriteString("        remote {\n            auth = eap-mschapv2\n            eap_id = %any\n        }\n")
	}
	b.WriteString("        children {\n            net {\n")
	b.WriteString("                local_ts = 0.0.0.0/0\n")
	b.WriteString("                esp_proposals = aes256gcm16,aes256-sha256,aes256-sha1,aes128-sha256,aes128-sha1,default\n")
	b.WriteString("                rekey_time = 1h\n")
	b.WriteString("            }\n        }\n    }\n}\n")

	addrs := make([]string, 0)
	for _, sub := range s.GetSubnetsForInbound(inbound) {
		addrs = append(addrs, sub+".0/24")
	}
	b.WriteString("pools {\n")
	fmt.Fprintf(&b, "    %s-pool {\n", base)
	fmt.Fprintf(&b, "        addrs = %s\n", strings.Join(addrs, ", "))
	if dns := poolDNS(settings); dns != "" {
		fmt.Fprintf(&b, "        dns = %s\n", dns)
	}
	b.WriteString("    }\n}\n")

	switch mode {
	case "psk":
		if psk := strings.TrimSpace(settings.Psk); psk != "" {
			b.WriteString("secrets {\n")
			fmt.Fprintf(&b, "    ike-%s {\n        secret = \"%s\"\n    }\n", base, escape(psk))
			b.WriteString("}\n")
		}
	case "eap-mschapv2":
		b.WriteString("secrets {\n")
		seen := map[string]bool{}
		for i := range settings.Clients {
			c := settings.Clients[i]
			if c.ID == "" || !c.Enable || seen[c.ID] || ValidateVpnUsername(c.ID) != nil {
				continue
			}
			seen[c.ID] = true
			fmt.Fprintf(&b, "    eap-%s {\n        secret = \"%s\"\n    }\n", c.ID, escape(c.Password))
		}
		b.WriteString("}\n")
	}
	return b.String()
}

func escape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, `"`, `\"`)
}

func poolDNS(settings *ikev2Settings) string {
	var parts []string
	if d := strings.TrimSpace(settings.Dns1); d != "" {
		parts = append(parts, d)
	}
	if d := strings.TrimSpace(settings.Dns2); d != "" {
		parts = append(parts, d)
	}
	return strings.Join(parts, ", ")
}

func (s *Ikev2Service) serverID(settings *ikev2Settings) string {
	if a := strings.TrimSpace(settings.ServerAddr); a != "" {
		return a
	}
	if ip := serverIP(); ip != "" {
		return ip
	}
	return "vpn-ui"
}

func serverIP() string {
	out, err := exec.CommandContext(context.Background(), "ip", "-4", "route", "get", "1.1.1.1").Output()
	if err == nil {
		parts := strings.Fields(string(out))
		for i, p := range parts {
			if p == "src" && i+1 < len(parts) {
				return parts[i+1]
			}
		}
	}
	return ""
}

// writeCertFiles publishes the server cert, key and CA where swanctl loads them.
func (s *Ikev2Service) writeCertFiles(inbound *model.Inbound, settings *ikev2Settings) error {
	base := s.certBaseName(inbound.Id)
	var certPEM, keyPEM []byte
	if settings.TlsUseFile {
		p, k := strings.TrimSpace(settings.CertificateFile), strings.TrimSpace(settings.KeyFile)
		if p == "" || k == "" {
			return nil
		}
		var err error
		if certPEM, err = os.ReadFile(p); err != nil {
			return fmt.Errorf("read IKEv2 cert %q: %w", p, err)
		}
		if keyPEM, err = os.ReadFile(k); err != nil {
			return fmt.Errorf("read IKEv2 key %q: %w", k, err)
		}
	} else {
		certPEM = []byte(strings.TrimSpace(settings.Certificate))
		keyPEM = []byte(strings.TrimSpace(settings.Key))
		if ca := strings.TrimSpace(settings.CaCert); ca != "" {
			certPEM = append(append(certPEM, '\n'), ca...)
		}
	}
	if len(certPEM) == 0 {
		return nil
	}
	if err := s.publishServerCert(base, certPEM, keyPEM); err != nil {
		return err
	}
	caPath := s.hostPath(vpncharon.X509CADir + "/" + base + "-ca.pem")
	if ca := strings.TrimSpace(settings.CaCert); ca != "" {
		if err := s.writeFile(caPath, ca, 0o644); err != nil {
			return err
		}
	} else {
		_ = os.Remove(caPath)
	}
	return nil
}

func (s *Ikev2Service) publishServerCert(base string, certPEM, keyPEM []byte) error {
	if err := s.writeFile(s.hostPath(vpncharon.X509Dir+"/"+base+"-server.pem"), string(certPEM), 0o644); err != nil {
		return err
	}
	// swanctl loads only the first certificate from a file, so split each
	// non-root intermediate into its own x509ca file.
	caDir := s.hostPath(vpncharon.X509CADir)
	if matches, err := filepath.Glob(caDir + "/" + base + "-chain*"); err == nil {
		for _, m := range matches {
			_ = os.Remove(m)
		}
	}
	rest := certPEM
	idx, n := 0, 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		idx++
		if idx == 1 {
			continue
		}
		crt, err := x509.ParseCertificate(block.Bytes)
		if err != nil || bytes.Equal(crt.RawSubject, crt.RawIssuer) {
			continue
		}
		n++
		if err := s.writeFile(fmt.Sprintf("%s/%s-chain%d.pem", caDir, base, n), string(pem.EncodeToMemory(block)), 0o644); err != nil {
			return err
		}
	}
	return s.writeFile(s.hostPath(vpncharon.PrivateDir+"/"+base+"-server.key"), string(keyPEM), 0o600)
}

// GenerateSelfSignedCert mints an RSA CA and server leaf. Native iOS/Windows
// IKEv2 clients require RSA and a SAN matching the dialed address.
func (s *Ikev2Service) GenerateSelfSignedCert(serverAddr string) (cert, key, ca string, err error) {
	host := strings.TrimSpace(serverAddr)
	if host == "" {
		host = serverIP()
	}
	cn := host
	if cn == "" {
		cn = "vpn-ui IKEv2 Server"
	}

	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", "", fmt.Errorf("generate CA key: %w", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{Organization: []string{"vpn-ui"}, CommonName: "vpn-ui IKEv2 CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return "", "", "", fmt.Errorf("create CA cert: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return "", "", "", err
	}

	srvKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", "", fmt.Errorf("generate server key: %w", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano() + 1),
		Subject:               pkix.Name{Organization: []string{"vpn-ui"}, CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if host != "" {
		leafTmpl.DNSNames = []string{host}
		if ip := net.ParseIP(host); ip != nil {
			leafTmpl.IPAddresses = []net.IP{ip}
		}
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		return "", "", "", fmt.Errorf("create server cert: %w", err)
	}
	keyDER := x509.MarshalPKCS1PrivateKey(srvKey)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})),
		string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: keyDER})),
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})), nil
}

func (s *Ikev2Service) SetupRouting() error {
	_ = s.runCmd("sysctl", "-w", "net.ipv4.ip_forward=1")
	_ = s.runCmd("modprobe", "esp4")
	_ = s.runCmd("modprobe", "xfrm_user")
	ensureVpnPolicyRoute(s.runCmd)
	if s.nftService == nil {
		return nil
	}
	return s.nftService.ApplyNftRules()
}

func (s *Ikev2Service) RestartServices() error {
	return vpncharon.Sync()
}

func (s *Ikev2Service) StopServices() error {
	return vpncharon.Stop()
}

func (s *Ikev2Service) InitIkev2() {
	inbounds, err := s.GetIkev2Inbounds()
	if err != nil || len(inbounds) == 0 {
		return
	}
	logger.Info("IKEv2: initializing services for", len(inbounds), "inbound(s)")
	if err := s.GenerateAllConfigs(); err != nil {
		logger.Warning("IKEv2: failed to generate configs:", err)
		return
	}
	if err := s.SetupRouting(); err != nil {
		logger.Warning("IKEv2: failed to setup routing:", err)
	}
	if err := s.RestartServices(); err != nil {
		logger.Warning("IKEv2: failed to restart services:", err)
	}
}

func (s *Ikev2Service) writeFile(path, content string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), mode)
}

func (s *Ikev2Service) runCmd(name string, args ...string) error {
	cmd := exec.CommandContext(context.Background(), name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		logger.Debugf("IKEv2: cmd '%s %s' failed: %s %v", name, strings.Join(args, " "), string(out), err)
		return err
	}
	return nil
}
