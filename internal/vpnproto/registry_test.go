package vpnproto

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestRegistryListsCustomProtocols(t *testing.T) {
	want := []model.Protocol{
		model.AnyTLS, model.GRE, model.IKEv2, model.L2TP, model.Naive,
		model.OpenConnect, model.OpenVPN, model.PPTP, model.SSH, model.SSTP,
	}
	got := List()
	if len(got) != len(want) {
		t.Fatalf("registry has %d protocols, want %d", len(got), len(want))
	}
	for i, def := range got {
		if def.Protocol != want[i] {
			t.Fatalf("definition %d = %q, want %q", i, def.Protocol, want[i])
		}
		if def.Name == "" {
			t.Fatalf("%q has no display name", def.Protocol)
		}
		if !def.Inbound && !def.Outbound {
			t.Fatalf("%q is neither inbound nor outbound", def.Protocol)
		}
	}
	for _, protocol := range want {
		if !IsCustom(protocol) {
			t.Fatalf("%q is missing from the custom registry", protocol)
		}
	}
}

func TestValidate(t *testing.T) {
	if err := Validate(model.GRE, `{"remote":"198.51.100.2"}`); err != nil {
		t.Fatalf("valid GRE settings rejected: %v", err)
	}
	if err := Validate(model.GRE, `{"remote":"nope"}`); err == nil {
		t.Fatal("invalid GRE remote accepted")
	}
	if err := Validate(model.GRE, `[]`); err == nil {
		t.Fatal("non-object settings accepted")
	}
	if err := Validate(model.OpenVPN, `{"proto":"sctp"}`); err == nil {
		t.Fatal("invalid OpenVPN proto accepted")
	}
	if err := Validate(model.VLESS, `{}`); err == nil {
		t.Fatal("native protocol treated as a custom protocol")
	}
}

func TestGREGValidation(t *testing.T) {
	def, ok := Get(model.GRE)
	if !ok || def.ValidateSettings == nil {
		t.Fatal("GRE must register a settings validator")
	}
	cases := []struct {
		name     string
		settings map[string]any
		wantErr  bool
	}{
		{"empty", map[string]any{}, false},
		{"mtu auto", map[string]any{"mtu": 0}, false},
		{"valid", map[string]any{"local": "192.0.2.1", "remote": "198.51.100.2", "mtu": 1400, "key": 42}, false},
		{"bad local", map[string]any{"local": "not-an-ip"}, true},
		{"bad remote", map[string]any{"remote": "300.1.1.1"}, true},
		{"mtu low", map[string]any{"mtu": 100}, true},
		{"mtu high", map[string]any{"mtu": 20000}, true},
		{"key negative", map[string]any{"key": -1}, true},
	}
	for _, tc := range cases {
		err := def.ValidateSettings(tc.settings)
		if (err != nil) != tc.wantErr {
			t.Fatalf("%s: error = %v, wantErr %v", tc.name, err, tc.wantErr)
		}
	}
}
