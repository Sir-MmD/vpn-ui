package vpnopenvpn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestRenderOpenVpnNft(t *testing.T) {
	script := renderOpenVpnNft([]ovpnNftPlan{
		{Iface: "tun-ovpn-2-t", Subnet: "10.3.2.0/24", Port: 12302},
		{Iface: "tun-ovpn-1-u", Subnet: "10.2.1.0/24", Port: 12301},
	})
	if !strings.Contains(script, "add table inet vpnopenvpn") {
		t.Fatal("missing table")
	}
	if !strings.Contains(script, `iifname "tun-ovpn-1-u" ip saddr 10.2.1.0/24`) {
		t.Fatalf("missing udp rule:\n%s", script)
	}
	if !strings.Contains(script, `iifname "tun-ovpn-2-t" ip saddr 10.3.2.0/24`) {
		t.Fatalf("missing tcp rule:\n%s", script)
	}
	if strings.Index(script, "tun-ovpn-1-u") > strings.Index(script, "tun-ovpn-2-t") {
		t.Fatalf("rules are not sorted:\n%s", script)
	}
	if !strings.Contains(script, "tproxy ip to :12301") || !strings.Contains(script, "tproxy ip to :12302") {
		t.Fatalf("tproxy ports missing:\n%s", script)
	}
}

func TestGenerateAllConfigs(t *testing.T) {
	root := t.TempDir()
	s := &OpenVpnService{configRoot: root}
	in := &model.Inbound{
		Id: 1, Protocol: model.OpenVPN, Port: 1194, Tag: "ovpn-1", Enable: true,
		Settings: `{"udpEnable":true,"tcpEnable":false,"tlsCryptEnable":false,"userLimit":1,` +
			`"caCert":"` + strings.ReplaceAll(ovpnTestCA, "\n", `\n`) + `",` +
			`"serverCert":"` + strings.ReplaceAll(ovpnTestCA, "\n", `\n`) + `",` +
			`"serverKey":"` + strings.ReplaceAll(ovpnTestCA, "\n", `\n`) + `",` +
			`"clients":[{"id":"alice","password":"p","email":"alice@example.com","enable":true}]}`,
	}
	if err := s.generateServerConfigs(in, false); err != nil {
		t.Fatalf("generateServerConfigs: %v", err)
	}
	if err := s.writeCertFiles(in); err != nil {
		t.Fatalf("writeCertFiles: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "server-1", "server-udp.conf")); err != nil {
		t.Fatalf("server config missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "server-1", "ca.crt")); err != nil {
		t.Fatalf("ca cert missing: %v", err)
	}
	ccd, err := os.ReadFile(filepath.Join(root, "server-1", "ccd-udp", "alice"))
	if err != nil {
		t.Fatalf("ccd missing: %v", err)
	}
	if !strings.Contains(string(ccd), "ifconfig-push 10.2.1.2 255.255.255.0") {
		t.Fatalf("ccd = %q", ccd)
	}
}
