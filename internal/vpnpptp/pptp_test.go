package vpnpptp

import (
	"os"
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
	if !strings.Contains(script, "tproxy ip to :12301") || !strings.Contains(script, "tproxy ip to :12302") {
		t.Fatalf("ports missing:\n%s", script)
	}
}
