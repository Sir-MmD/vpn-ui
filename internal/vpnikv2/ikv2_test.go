package vpnikv2

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func testInbound(authMode string) *model.Inbound {
	return &model.Inbound{
		Id: 1, Protocol: model.IKEv2, Port: 500, Tag: "ikev2", Enable: true,
		Settings: `{"authMode":"` + authMode + `","psk":"sekret","serverAddr":"vpn.example.com",` +
			`"dns1":"1.1.1.1","dns2":"","ipRanges":["10.6.1.2-10.6.1.254"],` +
			`"clients":[{"id":"alice","password":"p@ss","email":"a@example.com","enable":true},` +
			`{"id":"bob","password":"pw","email":"b@example.com","enable":false}]}`,
	}
}

func TestBuildConnConfEAP(t *testing.T) {
	svc := &Ikev2Service{}
	in := testInbound("eap-mschapv2")
	settings, err := svc.parseSettings(in)
	if err != nil {
		t.Fatal(err)
	}
	conf := svc.buildConnConf(in, settings)
	for _, want := range []string{
		"ikev2-1 {",
		"pools = ikev2-1-pool",
		"auth = eap-mschapv2",
		"certs = ikev2-1-server.pem",
		`eap-alice {`,
		`secret = "p@ss"`,
		"addrs = 10.6.1.0/24",
		"dns = 1.1.1.1",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q:\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "eap-bob") {
		t.Fatalf("disabled client written:\n%s", conf)
	}
}

func TestBuildConnConfPSK(t *testing.T) {
	svc := &Ikev2Service{}
	in := testInbound("psk")
	settings, _ := svc.parseSettings(in)
	conf := svc.buildConnConf(in, settings)
	if !strings.Contains(conf, "auth = psk") || !strings.Contains(conf, `ike-ikev2-1`) {
		t.Fatalf("bad psk conn:\n%s", conf)
	}
	if strings.Contains(conf, "eap-") {
		t.Fatalf("psk conn has EAP credentials:\n%s", conf)
	}
}

func TestCertFilesAndSAN(t *testing.T) {
	svc := &Ikev2Service{root: t.TempDir()}
	in := testInbound("eap-mschapv2")
	settings, _ := svc.parseSettings(in)
	cert, key, ca, err := svc.GenerateSelfSignedCert("vpn.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cert, "BEGIN CERTIFICATE") || !strings.Contains(key, "BEGIN RSA PRIVATE KEY") {
		t.Fatal("cert/key PEM missing")
	}
	settings.Certificate, settings.Key, settings.CaCert = cert, key, ca
	settings.TlsUseFile = false
	if err := svc.writeCertFiles(in, settings); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{
		"etc/swanctl/x509/ikev2-1-server.pem",
		"etc/swanctl/private/ikev2-1-server.key",
		"etc/swanctl/x509ca/ikev2-1-ca.pem",
	} {
		if _, err := os.Stat(filepath.Join(svc.root, rel)); err != nil {
			t.Errorf("%s missing: %v", rel, err)
		}
	}
}

func TestRenderIkev2Nft(t *testing.T) {
	script := renderIkev2Nft([]ikev2NftPlan{
		{Subnet: "10.6.2.0/24", Port: 12302},
		{Subnet: "10.6.1.0/24", Port: 12301},
	})
	if !strings.Contains(script, "add table inet vpnikv2") {
		t.Fatal("missing table")
	}
	if strings.Index(script, "10.6.1.0/24") > strings.Index(script, "10.6.2.0/24") {
		t.Fatalf("rules not sorted:\n%s", script)
	}
}
