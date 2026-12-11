package service

import (
	"encoding/json"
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
}
