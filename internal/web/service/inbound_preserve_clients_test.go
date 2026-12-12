package service

import (
	"encoding/json"
	"testing"
)

func TestPreserveSettingsClientsWhenOmitted(t *testing.T) {
	oldSettings := `{"dns1":"1.1.1.1","clients":[{"id":"l2tp-user","password":"secret","email":"u@example.com","enable":true}]}`
	newSettings := `{"dns1":"8.8.8.8","mtu":1400}`

	got := preserveSettingsClients(newSettings, oldSettings)
	var parsed struct {
		DNS1    string `json:"dns1"`
		MTU     int    `json:"mtu"`
		Clients []struct {
			ID       string `json:"id"`
			Password string `json:"password"`
			Email    string `json:"email"`
		} `json:"clients"`
	}
	if err := json.Unmarshal([]byte(got), &parsed); err != nil {
		t.Fatalf("merged settings are not JSON: %v", err)
	}
	if parsed.DNS1 != "8.8.8.8" || parsed.MTU != 1400 {
		t.Fatalf("edited fields were not kept: %+v", parsed)
	}
	if len(parsed.Clients) != 1 || parsed.Clients[0].ID != "l2tp-user" ||
		parsed.Clients[0].Password != "secret" || parsed.Clients[0].Email != "u@example.com" {
		t.Fatalf("stored clients were not preserved: %+v", parsed.Clients)
	}
}

func TestPreserveSettingsClientsExplicitEmptyClears(t *testing.T) {
	oldSettings := `{"clients":[{"id":"l2tp-user","password":"secret","email":"u@example.com","enable":true}]}`
	newSettings := `{"clients":[]}`

	got := preserveSettingsClients(newSettings, oldSettings)
	var parsed struct {
		Clients []any `json:"clients"`
	}
	if err := json.Unmarshal([]byte(got), &parsed); err != nil {
		t.Fatalf("settings are not JSON: %v", err)
	}
	if len(parsed.Clients) != 0 {
		t.Fatalf("explicit empty clients should clear, got %+v", parsed.Clients)
	}
}

func TestPreserveSettingsClientsLeavesMalformedInputAlone(t *testing.T) {
	const newSettings = `not-json`
	if got := preserveSettingsClients(newSettings, `{"clients":[]}`); got != newSettings {
		t.Fatalf("malformed new settings changed: %q", got)
	}
	const oldSettings = `not-json`
	if got := preserveSettingsClients(`{"dns1":"1.1.1.1"}`, oldSettings); got != `{"dns1":"1.1.1.1"}` {
		t.Fatalf("settings changed with malformed old settings: %q", got)
	}
}
