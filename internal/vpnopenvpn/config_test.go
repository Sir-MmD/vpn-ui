package vpnopenvpn

import (
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestGenerateSelfSignedCA(t *testing.T) {
	s := &OpenVpnService{}
	ca, caKey, cert, key, tc, err := s.GenerateSelfSignedCA()
	if err != nil {
		t.Fatalf("GenerateSelfSignedCA: %v", err)
	}
	for name, got := range map[string]string{"ca": ca, "caKey": caKey, "cert": cert, "key": key} {
		block, _ := pem.Decode([]byte(got))
		if block == nil {
			t.Fatalf("%s is not PEM", name)
		}
		if strings.Contains(name, "Key") || name == "key" {
			if !strings.Contains(block.Type, "PRIVATE KEY") {
				t.Fatalf("%s block type = %q", name, block.Type)
			}
		}
	}
	if !strings.Contains(tc, "BEGIN OpenVPN Static key V1") || !strings.Contains(tc, "END OpenVPN Static key V1") {
		t.Fatalf("tls-crypt key is not an OpenVPN static key:\n%s", tc)
	}
	caBlock, _ := pem.Decode([]byte(ca))
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}
	if !caCert.IsCA || !caCert.BasicConstraintsValid {
		t.Fatal("generated CA is not a CA")
	}
	certBlock, _ := pem.Decode([]byte(cert))
	serverCert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		t.Fatalf("parse server cert: %v", err)
	}
	if err := serverCert.CheckSignatureFrom(caCert); err != nil {
		t.Fatalf("server cert is not signed by the CA: %v", err)
	}
	if got := serverCert.ExtKeyUsage; len(got) != 1 || got[0] != x509.ExtKeyUsageServerAuth {
		t.Fatalf("server cert ext key usage = %v", got)
	}
}

func TestOpenVpnServerConfigHasTheRoutingHooks(t *testing.T) {
	s := &OpenVpnService{}
	in := &model.Inbound{
		Id: 4, Protocol: model.OpenVPN, Port: 1194, Tag: "ovpn-4", Enable: true,
		Settings: `{"udpEnable":true,"tcpEnable":false,"tlsCryptEnable":false,` +
			`"caCert":"` + strings.ReplaceAll(ovpnTestCA, "\n", `\n`) + `"}`,
	}
	settings, err := s.parseSettings(in)
	if err != nil {
		t.Fatal(err)
	}
	cfg := s.buildServerConfig(in, settings, "udp", 1194, "/usr/local/bin/vpn-ui")
	for _, want := range []string{
		"port 1194",
		"proto udp",
		"dev tun-ovpn-4-u",
		"server 10.2.4.0 255.255.255.0",
		"data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305",
		"auth-user-pass-verify \"/usr/local/bin/vpn-ui openvpn-auth 4\" via-file",
		"client-connect \"/usr/local/bin/vpn-ui openvpn-connect 4\"",
		"management /var/run/openvpn/mgmt-4-udp.sock unix",
		"push \"block-ipv6\"",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("server config missing %q:\n%s", want, cfg)
		}
	}
	if strings.Contains(cfg, "tls-crypt") {
		t.Errorf("tls-crypt off but directive present:\n%s", cfg)
	}
}

func TestOpenVpnClientConfigUsesExternalProxy(t *testing.T) {
	s := &OpenVpnService{}
	in := &model.Inbound{
		Id: 2, Protocol: model.OpenVPN, Port: 1194, Listen: "0.0.0.0", Enable: true,
		Settings: `{"udpEnable":true,"tcpEnable":false,"tlsCryptEnable":false,` +
			`"externalProxy":[{"dest":"relay.example.com","port":443},{"dest":"backup.example.com","port":0}],` +
			`"caCert":"` + strings.ReplaceAll(ovpnTestCA, "\n", `\n`) + `"}`,
	}
	cfg, err := s.GenerateClientConfig(in, "udp", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg, "remote relay.example.com 443") {
		t.Errorf("external proxy port missing:\n%s", cfg)
	}
	if !strings.Contains(cfg, "remote backup.example.com 1194") {
		t.Errorf("port-less external proxy did not inherit the transport port:\n%s", cfg)
	}
}
