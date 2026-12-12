package vpnl2tp

import (
	"os"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func testInbound(id int, clients string) *model.Inbound {
	return &model.Inbound{
		Id: id, Protocol: model.L2TP, Port: 1701, Tag: "l2tp", Enable: true,
		Settings: `{"ipsecEnable":true,"ipsecPsk":"p@ss\"word","allowRaw":false,"ipRanges":["10.0.` + itoa(id) + `.2-10.0.` + itoa(id) + `.10"],` +
			`"dns1":"1.1.1.1","dns2":"","mtu":1400,"clients":[` + clients + `]}`,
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

func TestBuildL2tpConfigs(t *testing.T) {
	svc := &L2tpService{root: t.TempDir()}
	in := testInbound(3, `{"id":"alice","password":"pw","email":"a@example.com","enable":true}`)
	if err := svc.writeXl2tpdConfig([]*model.Inbound{in}); err != nil {
		t.Fatal(err)
	}
	if err := svc.writePPPOptions(in); err != nil {
		t.Fatal(err)
	}
	conf, err := os.ReadFile(svc.xl2tpdConfPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(conf), "ip range = 10.0.3.2-10.0.3.10") ||
		!strings.Contains(string(conf), "local ip = 10.0.3.1") ||
		!strings.Contains(string(conf), "pppoptfile = "+svc.pppOptionsPath()) {
		t.Fatalf("bad xl2tpd.conf:\n%s", conf)
	}
	opts, err := os.ReadFile(svc.pppOptionsPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(opts), "radius") || strings.Contains(string(opts), "plugin") {
		t.Fatalf("local-auth options must not reference RADIUS:\n%s", opts)
	}
	if !strings.Contains(string(opts), "name l2tp") || !strings.Contains(string(opts), "require-mschap-v2") {
		t.Fatalf("bad options.xl2tpd:\n%s", opts)
	}
}

func TestGenerateIPsecConfig(t *testing.T) {
	svc := &L2tpService{root: t.TempDir()}
	in := testInbound(3, `{"id":"alice","password":"pw","email":"a@example.com","enable":true}`)
	if err := svc.GenerateIPsecConfig([]*model.Inbound{in}); err != nil {
		t.Fatal(err)
	}
	conf, err := os.ReadFile(svc.ipsecConfPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(conf), "conn l2tp-psk") ||
		!strings.Contains(string(conf), "leftprotoport=17/1701") ||
		!strings.Contains(string(conf), "type=transport") {
		t.Fatalf("bad ipsec.conf:\n%s", conf)
	}
	secrets, err := os.ReadFile(svc.ipsecSecretsPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secrets), `: PSK "p@ss\"word"`) {
		t.Fatalf("bad ipsec.secrets:\n%s", secrets)
	}
	if st, err := os.Stat(svc.ipsecSecretsPath()); err == nil && st.Mode().Perm() != 0o600 {
		t.Fatalf("ipsec.secrets mode = %o, want 600", st.Mode().Perm())
	}
}

func TestRenderL2tpNft(t *testing.T) {
	script := renderL2tpNft([]l2tpNftPlan{
		{Subnet: "10.0.2.0/24", Port: 12302},
		{Subnet: "10.0.1.0/24", Port: 12301},
	}, true)
	if !strings.Contains(script, "add table inet vpnl2tp") {
		t.Fatal("missing table")
	}
	if !strings.Contains(script, "fib daddr type local accept") {
		t.Fatalf("missing local-destination bypass:\n%s", script)
	}
	if strings.Index(script, "10.0.1.0/24") > strings.Index(script, "10.0.2.0/24") {
		t.Fatalf("rules not sorted:\n%s", script)
	}
	if !strings.Contains(script, "udp dport 1701 meta secpath exists accept") ||
		!strings.Contains(script, "udp dport 1701 drop") {
		t.Fatalf("raw-L2TP filter missing:\n%s", script)
	}
	if script := renderL2tpNft(nil, false); strings.Contains(script, "dport 1701 drop") {
		t.Fatalf("raw filter emitted when not required:\n%s", script)
	}
}
