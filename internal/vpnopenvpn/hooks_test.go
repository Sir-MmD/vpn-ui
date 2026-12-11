package vpnopenvpn

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/dbtest"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestHandleAuth(t *testing.T) {
	dbtest.InitDB(t, filepath.Join(t.TempDir(), "x-ui.db"))
	in := &model.Inbound{
		Protocol: model.OpenVPN, Port: 1194, Tag: "ovpn-auth", Enable: true,
		Settings: `{"udpEnable":true,"tcpEnable":false,"clients":[` +
			`{"id":"alice","password":"s3cret","email":"alice@example.com","enable":true},` +
			`{"id":"bob","password":"pw","email":"bob@example.com","enable":false}]}`,
	}
	if err := database.GetDB().Create(in).Error; err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	cred := func(user, pass string) string {
		p := filepath.Join(t.TempDir(), "auth.txt")
		if err := os.WriteFile(p, []byte(user+"\n"+pass+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := []struct {
		name string
		user string
		pass string
		want int
	}{
		{"ok", "alice", "s3cret", 0},
		{"bad password", "alice", "nope", 1},
		{"unknown user", "carol", "s3cret", 1},
		{"disabled", "bob", "pw", 1},
	}
	for _, tc := range cases {
		if got := HandleAuth([]string{strconv.Itoa(in.Id), cred(tc.user, tc.pass)}); got != tc.want {
			t.Fatalf("%s: HandleAuth = %d, want %d", tc.name, got, tc.want)
		}
	}
}
