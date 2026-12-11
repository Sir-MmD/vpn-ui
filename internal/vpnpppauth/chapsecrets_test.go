package vpnpppauth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func inbound(id int, proto model.Protocol, clients string) *model.Inbound {
	base := 0
	if proto == model.PPTP {
		base = 1
	}
	return &model.Inbound{
		Id: id, Protocol: proto, Enable: true,
		Settings: `{"ipRanges":["10.` + itoa(base) + `.` + itoa(id) + `.2-10.` + itoa(base) + `.` + itoa(id) + `.10"],"clients":[` + clients + `]}`,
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

func TestBuildMergesProtocols(t *testing.T) {
	pptp := inbound(7, model.PPTP, `{"id":"alice","password":"one","enable":true},`+
		`{"id":"bob","password":"has space","enable":true,"slot":1}`)
	l2tp := inbound(3, model.L2TP, `{"id":"alice","password":"two","enable":true},`+
		`{"id":"carol","password":"pw","enable":false}`)
	body := Build([]*model.Inbound{pptp, l2tp})

	for _, want := range []string{
		"alice pptp one 10.1.7.2",
		`bob pptp "has space" 10.1.7.3`,
		"alice l2tp two 10.0.3.2",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "carol") {
		t.Errorf("disabled client written:\n%s", body)
	}
}

func TestBuildDuplicateSameServerKeepsFirst(t *testing.T) {
	a := inbound(1, model.PPTP, `{"id":"alice","password":"one","enable":true}`)
	b := inbound(2, model.PPTP, `{"id":"alice","password":"two","enable":true}`)
	body := Build([]*model.Inbound{a, b})
	if got := strings.Count(body, "alice pptp"); got != 1 {
		t.Fatalf("duplicate written %d times:\n%s", got, body)
	}
	if !strings.Contains(body, "alice pptp one") {
		t.Fatalf("first account not kept:\n%s", body)
	}
}

func TestWriteToMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "etc", "ppp", "chap-secrets")
	in := inbound(4, model.L2TP, `{"id":"dave","password":"pw","enable":true}`)
	if err := WriteTo(path, []*model.Inbound{in}); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(path); err != nil {
		t.Fatal(err)
	} else if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 600", st.Mode().Perm())
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "dave l2tp pw 10.0.4.2") {
		t.Fatalf("bad body:\n%s", data)
	}
}

func TestAccountIPWalk(t *testing.T) {
	ranges := []string{"10.1.1.2-10.1.1.4", "10.1.2.2-10.1.2.254"}
	for slot, want := range []string{"10.1.1.2", "10.1.1.3", "10.1.1.4", "10.1.2.2"} {
		if got := accountIP(ranges, slot); got != want {
			t.Errorf("slot %d = %q, want %q", slot, got, want)
		}
	}
	if got := accountIP(ranges, 999); got != "" {
		t.Errorf("past capacity = %q, want empty", got)
	}
}
