package vpnsstp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func testInbound() *model.Inbound {
	return &model.Inbound{
		Id: 7, Protocol: model.SSTP, Port: 443, Tag: "sstp-7", Enable: true,
		Settings: `{"ipRanges":["10.5.7.2-10.5.7.254"],"userLimit":2,"dns1":"1.1.1.1","dns2":"","mtu":1400,` +
			`"clients":[{"id":"alice","password":"Passw0rd!","email":"a@example.com","enable":true},` +
			`{"id":"bob","password":"pw","email":"b@example.com","enable":true,"slot":1},` +
			`{"id":"carol","password":"pw","email":"c@example.com","enable":false}]}`,
	}
}

func TestBuildServerConfigLocalAuth(t *testing.T) {
	svc := &SstpService{configRoot: t.TempDir()}
	inbound := testInbound()
	settings, err := svc.parseSettings(inbound)
	if err != nil {
		t.Fatal(err)
	}
	conf := svc.buildServerConfig(inbound, settings)

	for _, want := range []string{
		"[modules]",
		"chap-secrets",
		"auth_mschap_v2",
		"ippool",
		"[chap-secrets]",
		"encrypted=1",
		"10.5.7.2-3,name=acct1",
		"10.5.7.4-5,name=acct2",
		"gw-ip-address=10.5.7.1",
		"ssl-pemfile=" + svc.configDir(7) + "/server.crt",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("config missing %q:\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "[radius]") || strings.Contains(conf, "radius[") {
		t.Errorf("local-auth config must not reference RADIUS:\n%s", conf)
	}
	if strings.Contains(conf, "carol") {
		t.Errorf("disabled client leaked into config:\n%s", conf)
	}
}

func TestWriteChapSecrets(t *testing.T) {
	root := t.TempDir()
	svc := &SstpService{configRoot: root}
	inbound := testInbound()
	if err := svc.writeChapSecrets(inbound); err != nil {
		t.Fatalf("writeChapSecrets: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(root, "server-7", "chap-secrets"))
	if err != nil {
		t.Fatalf("chap-secrets missing: %v", err)
	}
	text := string(data)
	wantHash := ntHashHex("Passw0rd!")
	if !strings.Contains(text, "alice * "+wantHash+" acct1") {
		t.Fatalf("alice credential missing/wrong:\n%s", text)
	}
	if !strings.Contains(text, "bob * "+ntHashHex("pw")+" acct2") {
		t.Fatalf("bob credential missing/wrong:\n%s", text)
	}
	if strings.Contains(text, "carol") {
		t.Fatalf("disabled client written:\n%s", text)
	}
	if st, err := os.Stat(filepath.Join(root, "server-7", "chap-secrets")); err == nil && st.Mode().Perm() != 0o600 {
		t.Fatalf("chap-secrets mode = %o, want 600", st.Mode().Perm())
	}
}

func TestNTHashKnownVector(t *testing.T) {
	// RFC 1320 / MS-NLMP test vector: MD4 of UTF-16LE "password".
	if got := ntHashHex("password"); got != "8846f7eaee8fb117ad06bdd830b7586c" {
		t.Fatalf("ntHashHex(password) = %s", got)
	}
}

func TestSstpAccountIPs(t *testing.T) {
	ranges := []string{"10.5.1.2-10.5.1.4", "10.5.2.2-10.5.2.254"}
	tests := []struct {
		slot int
		k    int
		want []string
	}{
		{0, 2, []string{"10.5.1.2", "10.5.1.3"}},
		// The first range holds one K=2 block; the next slot spills into the next
		// range rather than crossing the boundary.
		{1, 2, []string{"10.5.2.2", "10.5.2.3"}},
		{2, 2, []string{"10.5.2.4", "10.5.2.5"}},
		{0, 1, []string{"10.5.1.2"}},
	}
	for _, tt := range tests {
		got := sstpAccountIPs(ranges, tt.slot, tt.k)
		if strings.Join(got, ",") != strings.Join(tt.want, ",") {
			t.Errorf("slot=%d k=%d = %v, want %v", tt.slot, tt.k, got, tt.want)
		}
	}
}

func TestRenderSstpNft(t *testing.T) {
	script := renderSstpNft([]sstpNftPlan{
		{Subnet: "10.5.2.0/24", Port: 12307},
		{Subnet: "10.5.1.0/24", Port: 12307},
	})
	if !strings.Contains(script, "add table inet vpnsstp") {
		t.Fatal("missing table")
	}
	if strings.Index(script, "10.5.1.0/24") > strings.Index(script, "10.5.2.0/24") {
		t.Fatalf("rules not sorted:\n%s", script)
	}
	if !strings.Contains(script, "tproxy ip to :12307") {
		t.Fatalf("port missing:\n%s", script)
	}
}
