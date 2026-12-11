package service

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

func decodeInboundSettings(t *testing.T, tag string, cfg *xray.Config) map[string]any {
	t.Helper()
	for i := range cfg.InboundConfigs {
		if cfg.InboundConfigs[i].Tag != tag {
			continue
		}
		var settings map[string]any
		if err := json.Unmarshal(cfg.InboundConfigs[i].Settings, &settings); err != nil {
			t.Fatalf("decode %s settings: %v", tag, err)
		}
		return settings
	}
	t.Fatalf("inbound %s not found in the generated config", tag)
	return nil
}

func TestGetXrayConfig_EmitsAnyTLSClients(t *testing.T) {
	setupConflictDB(t)
	in := &model.Inbound{
		Tag: "in-8443-anytls", Enable: true, Listen: "127.0.0.1", Port: 8443, Protocol: model.AnyTLS,
		Settings:       `{"clients":[{"email":"ivy@example.test","password":"anytls-pass","enable":true}],"paddingScheme":["stop=8"]}`,
		StreamSettings: `{"network":"tcp","security":"none"}`,
	}
	if _, _, err := (&InboundService{}).AddInbound(in); err != nil {
		t.Fatalf("AddInbound: %v", err)
	}
	cfg, err := (&XrayService{}).GetXrayConfig()
	if err != nil {
		t.Fatalf("GetXrayConfig: %v", err)
	}
	settings := decodeInboundSettings(t, in.Tag, cfg)
	clients, _ := settings["clients"].([]any)
	if len(clients) != 1 {
		t.Fatalf("clients = %v", settings["clients"])
	}
	client, _ := clients[0].(map[string]any)
	if client["password"] != "anytls-pass" {
		t.Fatalf("AnyTLS password = %v", client["password"])
	}
	assertForkCoreAccepts(t, in.Tag, cfg)
}

func TestGetXrayConfig_EmitsNaiveUsername(t *testing.T) {
	setupConflictDB(t)
	in := &model.Inbound{
		Tag: "in-8443-naive", Enable: true, Listen: "127.0.0.1", Port: 8443, Protocol: model.Naive,
		Settings:       `{"network":"tcp","masquerade":{"type":"404"},"clients":[{"email":"ivy@example.test","naiveUsername":"ivy","password":"naive-pass","enable":true}]}`,
		StreamSettings: `{"network":"tcp","security":"none"}`,
	}
	if _, _, err := (&InboundService{}).AddInbound(in); err != nil {
		t.Fatalf("AddInbound: %v", err)
	}
	cfg, err := (&XrayService{}).GetXrayConfig()
	if err != nil {
		t.Fatalf("GetXrayConfig: %v", err)
	}
	settings := decodeInboundSettings(t, in.Tag, cfg)
	clients, _ := settings["clients"].([]any)
	if len(clients) != 1 {
		t.Fatalf("clients = %v", settings["clients"])
	}
	client, _ := clients[0].(map[string]any)
	if client["username"] != "ivy" || client["password"] != "naive-pass" {
		t.Fatalf("Naive client = %v", client)
	}
	assertForkCoreAccepts(t, in.Tag, cfg)
}

// assertForkCoreAccepts runs the emitted inbound through the real patched core
// (when its built binary is present). The stock xray-core Go module cannot build
// anytls/naive configs, so this is the only honest acceptance check for them.
func assertForkCoreAccepts(t *testing.T, tag string, cfg *xray.Config) {
	t.Helper()
	bin, err := filepath.Abs(filepath.Join("..", "..", "corebundle", "core", runtime.GOARCH, "xray"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("patched core binary not built at %s", bin)
	}
	for i := range cfg.InboundConfigs {
		if cfg.InboundConfigs[i].Tag != tag {
			continue
		}
		full := map[string]any{
			"log":      map[string]any{"loglevel": "warning"},
			"inbounds": []any{cfg.InboundConfigs[i]},
			"outbounds": []any{
				map[string]any{"protocol": "freedom"},
			},
		}
		raw, err := json.Marshal(full)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(bin, "run", "-test", "-c", path).CombinedOutput()
		if err != nil {
			t.Fatalf("patched core rejected %s: %v\n%s", tag, err, out)
		}
		return
	}
	t.Fatalf("inbound %s not found in the generated config", tag)
}
