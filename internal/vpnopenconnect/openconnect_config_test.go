package vpnopenconnect

import (
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestGenerateSelfSignedCert(t *testing.T) {
	s := &OcservService{}
	certPEM, keyPEM, err := s.GenerateSelfSignedCert("vpn.example.com")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		t.Fatal("cert is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	if cert.Subject.CommonName != "vpn.example.com" {
		t.Fatalf("CN = %q", cert.Subject.CommonName)
	}
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "vpn.example.com" {
		t.Fatalf("SAN = %v", cert.DNSNames)
	}
	if !strings.Contains(keyPEM, "PRIVATE KEY") {
		t.Fatalf("key is not PEM: %s", keyPEM[:20])
	}
}

func TestOpenConnectServerConfig(t *testing.T) {
	s := &OcservService{}
	in := &model.Inbound{
		Id: 3, Protocol: model.OpenConnect, Port: 443, Tag: "oc-3", Enable: true,
		Settings: `{"tlsUseFile":true,"certificateFile":"/etc/ocserv/s.crt",` +
			`"keyFile":"/etc/ocserv/s.key","dns1":"1.1.1.1","mtu":1400,"userLimit":2}`,
	}
	settings, err := s.parseSettings(in)
	if err != nil {
		t.Fatal(err)
	}
	cfg := s.buildServerConfig(in, settings)
	for _, want := range []string{
		"tcp-port = 443",
		"udp-port = 443",
		"server-cert = /etc/ocserv/s.crt",
		"server-key = /etc/ocserv/s.key",
		"auth = \"radius[",
		"max-same-clients = 0",
		"mtu = 1400",
		"dns = 1.1.1.1",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("config missing %q:\n%s", want, cfg)
		}
	}
	if strings.Contains(cfg, "isolate-workers = true") {
		t.Error("isolate-workers must be disabled for the --disable-seccomp build")
	}
}
