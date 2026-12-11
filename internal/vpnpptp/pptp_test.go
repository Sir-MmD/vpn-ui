package vpnpptp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func testInbound(id int, clients string) *model.Inbound {
	return &model.Inbound{
		Id: id, Protocol: model.PPTP, Port: 1723, Tag: "pptp", Enable: true,
		Settings: `{"ipRanges":["10.1.` + itoa(id) + `.2-10.1.` + itoa(id) + `.10"],"dns1":"1.1.1.1","dns2":"","mtu":1400,"clients":[` + clients + `]}`,
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var out []byte
	for n > 0 {
		out = append([]byte{byte('0' + n%10)}, out...)
		n /= 10
	}
	return string(out)
}

func TestBuildConfigsLocalAuth(t *testing.T) {
	svc := &PptpService{root: t.TempDir()}
	in := testInbound(7, `{"id":"alice","password":"s3cret","email":"a@example.com","enable":true},`+
		`{"id":"bob","password":"has space","email":"b@example.com","enable":true,"slot":1},`+
		`{"id":"carol","password":"pw","email":"c@example.com","enable":false}`)
	inbounds := []*model.Inbound{in}
	if err := svc.writePptpdConfig(inbounds); err != nil {
		t.Fatal(err)
	}
	if err := svc.writePPPOptions(in); err != nil {
		t.Fatal(err)
	}
	if err := svc.writeChapSecrets(inbounds); err != nil {
		t.Fatal(err)
	}
	conf, err := os.ReadFile(svc.pptpdConfPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(conf), "localip 10.1.7.1") || !strings.Contains(string(conf), "remoteip 10.1.7.2-10") {
		t.Fatalf("bad pptpd.conf:\n%s", conf)
	}
	opts, err := os.ReadFile(svc.pppOptionsPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(opts), "radius") || strings.Contains(string(opts), "plugin") {
		t.Fatalf("local-auth options must not reference RADIUS:\n%s", opts)
	}
	if !strings.Contains(string(opts), "require-mschap-v2") || !strings.Contains(string(opts), "name pptp") {
		t.Fatalf("bad pptp-options:\n%s", opts)
	}
	secrets, err := os.ReadFile(svc.chapSecretsPath())
	if err != nil {
		t.Fatal(err)
	}
	text := string(secrets)
	if !strings.Contains(text, "alice pptp s3cret 10.1.7.2") || !strings.Contains(text, `bob pptp "has space" 10.1.7.3`) {
		t.Fatalf("bad chap-secrets:\n%s", text)
	}
	if strings.Contains(text, "carol") {
		t.Fatalf("disabled client written:\n%s", text)
	}
	if st, err := os.Stat(svc.chapSecretsPath()); err == nil && st.Mode().Perm() != 0o600 {
		t.Fatalf("chap-secrets mode = %o, want 600", st.Mode().Perm())
	}
}

func TestChapSecretsDuplicateUsernames(t *testing.T) {
	root := t.TempDir()
	svc := &PptpService{root: root}
	a := testInbound(1, `{"id":"alice","password":"one","email":"a@example.com","enable":true}`)
	b := testInbound(2, `{"id":"alice","password":"two","email":"b@example.com","enable":true}`)
	if err := svc.writeChapSecrets([]*model.Inbound{a, b}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(root, "etc", "ppp", "chap-secrets"))
	if got := strings.Count(string(data), "alice pptp"); got != 1 {
		t.Fatalf("duplicate username written %d times:\n%s", got, data)
	}
}

func TestPptpAccountIP(t *testing.T) {
	ranges := []string{"10.1.1.2-10.1.1.4", "10.1.2.2-10.1.2.254"}
	for slot, want := range []string{"10.1.1.2", "10.1.1.3", "10.1.1.4", "10.1.2.2"} {
		if got := pptpAccountIP(ranges, slot); got != want {
			t.Errorf("slot %d = %q, want %q", slot, got, want)
		}
	}
	if got := pptpAccountIP(ranges, 999); got != "" {
		t.Errorf("past capacity = %q, want empty", got)
	}
}

func TestRenderPptpNft(t *testing.T) {
	script := renderPptpNft([]pptpNftPlan{
		{Subnet: "10.1.2.0/24", Port: 12302},
		{Subnet: "10.1.1.0/24", Port: 12301},
	})
	if !strings.Contains(script, "add table inet vpnpptp") {
		t.Fatal("missing table")
	}
	if strings.Index(script, "10.1.1.0/24") > strings.Index(script, "10.1.2.0/24") {
		t.Fatalf("rules not sorted:\n%s", script)
	}
	if !strings.Contains(script, "tproxy to :12301") || !strings.Contains(script, "tproxy to :12302") {
		t.Fatalf("ports missing:\n%s", script)
	}
}
