package vpnopenvpn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestWriteClientConfigDirSingleDevice(t *testing.T) {
	root := t.TempDir()
	s := &OpenVpnService{configRoot: root}
	in := &model.Inbound{
		Id: 1, Protocol: model.OpenVPN, Port: 1194, Tag: "ovpn-1", Enable: true,
	}
	settingsJSON := `{"udpEnable":true,"tcpEnable":false,"userLimit":1,"clients":[` +
		`{"id":"alice","password":"p","email":"alice@example.com","enable":true}]}`
	settings, err := s.parseSettings(&model.Inbound{Settings: settingsJSON})
	if err != nil {
		t.Fatal(err)
	}
	in.Settings = settingsJSON
	if err := s.writeClientConfigDir(in, settings, "udp", false); err != nil {
		t.Fatalf("writeClientConfigDir: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(root, "server-1", "ccd-udp", "alice"))
	if err != nil {
		t.Fatalf("ccd file: %v", err)
	}
	if !strings.Contains(string(data), "ifconfig-push 10.2.1.2 255.255.255.0") {
		t.Fatalf("ccd = %q", data)
	}
}

func TestWriteClientConfigDirMultiDeviceBlock(t *testing.T) {
	root := t.TempDir()
	s := &OpenVpnService{configRoot: root}
	settingsJSON := `{"udpEnable":true,"tcpEnable":false,"userLimit":2,"clients":[` +
		`{"id":"alice","password":"p","email":"alice@example.com","enable":true}]}`
	settings, err := s.parseSettings(&model.Inbound{Settings: settingsJSON})
	if err != nil {
		t.Fatal(err)
	}
	in := &model.Inbound{
		Id: 2, Protocol: model.OpenVPN, Port: 1194, Tag: "ovpn-2", Enable: true,
		Settings: settingsJSON,
	}
	if err := s.writeClientConfigDir(in, settings, "udp", false); err != nil {
		t.Fatalf("writeClientConfigDir: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(root, "server-2", "blocks-udp", "alice"))
	if err != nil {
		t.Fatalf("block file: %v", err)
	}
	fields := strings.Fields(string(data))
	if len(fields) != 3 || fields[0] != "255.255.255.0" {
		t.Fatalf("block = %q", data)
	}
	if _, err := os.Stat(filepath.Join(root, "server-2", "ccd-udp", "alice")); !os.IsNotExist(err) {
		t.Fatal("K>=2 must not pin a static ccd file")
	}
}
