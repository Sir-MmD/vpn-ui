// Package vpnproto is the extension registry for vpn-ui's custom protocols.
//
// 3x-ui's native protocols live in the inbound service's switch statements. The
// vpn-ui daemon protocols (OpenVPN, L2TP, GRE, ...) are added on top: each one
// registers its metadata, backend kind and settings validator here, and the
// inbound/client services consult the registry before dispatching to a handler.
// The actual per-protocol handlers land phase by phase; Ready reports whether a
// definition is wired end to end yet.
package vpnproto

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

// Definition describes one custom protocol and how it is hosted.
type Definition struct {
	Protocol    model.Protocol `json:"protocol"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	DefaultPort int            `json:"defaultPort"`
	// Inbound/Outbound report which directions the registry implements.
	Inbound  bool `json:"inbound"`
	Outbound bool `json:"outbound"`
	// Backend is how the data plane is hosted: "daemon" (bundled userspace
	// daemon), "kernel" (netlink), "xray" (patched core), or "".
	Backend string `json:"backend"`
	// NeedsRoot marks protocols that create interfaces or run privileged
	// daemons.
	NeedsRoot bool `json:"needsRoot"`
	// Ready reports whether the handler is wired end to end. A false value is
	// deliberate during the port: the definition reserves the slug and lets the
	// UI validate settings before the data plane lands.
	Ready bool `json:"ready"`
	// ValidateSettings checks the inbound settings object. Nil means no
	// protocol-specific validation beyond JSON parsing.
	ValidateSettings func(map[string]any) error `json:"-"`
}

var registry = map[model.Protocol]Definition{}

// Register adds a definition. Registering the same protocol twice is a
// programming error and panics, so a duplicate cannot silently shadow a handler.
func Register(def Definition) {
	if def.Protocol == "" {
		panic("vpnproto: protocol slug is required")
	}
	if _, exists := registry[def.Protocol]; exists {
		panic(fmt.Sprintf("vpnproto: protocol %q registered twice", def.Protocol))
	}
	registry[def.Protocol] = def
}

// Get returns the definition for a protocol slug.
func Get(protocol model.Protocol) (Definition, bool) {
	def, ok := registry[protocol]
	return def, ok
}

// List returns every definition ordered by slug.
func List() []Definition {
	out := make([]Definition, 0, len(registry))
	for _, def := range registry {
		out = append(out, def)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Protocol < out[j].Protocol })
	return out
}

// IsCustom reports whether the slug belongs to the custom protocol registry.
func IsCustom(protocol model.Protocol) bool {
	_, ok := registry[protocol]
	return ok
}

// Validate parses an inbound settings JSON object and runs the protocol's
// validator. An empty document is treated as an empty object.
func Validate(protocol model.Protocol, settings string) error {
	def, ok := Get(protocol)
	if !ok {
		return fmt.Errorf("protocol %q is not registered", protocol)
	}
	if strings.TrimSpace(settings) == "" {
		settings = "{}"
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(settings), &obj); err != nil {
		return fmt.Errorf("settings must be a JSON object: %w", err)
	}
	if def.ValidateSettings != nil {
		return def.ValidateSettings(obj)
	}
	return nil
}

func init() {
	Register(Definition{
		Protocol: model.OpenVPN, Name: "OpenVPN", Description: "OpenVPN TLS server with per-account profiles.",
		DefaultPort: 1194, Inbound: true, Outbound: true, Backend: "daemon", NeedsRoot: true,
		Ready:            true,
		ValidateSettings: validateOpenVPN,
	})
	Register(Definition{
		Protocol: model.OpenConnect, Name: "OpenConnect", Description: "Cisco AnyConnect-compatible ocserv server.",
		DefaultPort: 443, Inbound: true, Outbound: true, Backend: "daemon", NeedsRoot: true,
		Ready: true,
	})
	Register(Definition{
		Protocol: model.SSTP, Name: "SSTP", Description: "SSTP server through accel-ppp.",
		DefaultPort: 443, Inbound: true, Outbound: true, Backend: "daemon", NeedsRoot: true,
	})
	Register(Definition{
		Protocol: model.L2TP, Name: "L2TP/IPsec", Description: "L2TP server with optional IPsec (xl2tpd).",
		DefaultPort: 1701, Inbound: true, Outbound: true, Backend: "daemon", NeedsRoot: true,
	})
	Register(Definition{
		Protocol: model.PPTP, Name: "PPTP", Description: "Legacy PPTP server (pptpd).",
		DefaultPort: 1723, Inbound: true, Outbound: true, Backend: "daemon", NeedsRoot: true,
	})
	Register(Definition{
		Protocol: model.IKEv2, Name: "IKEv2", Description: "IKEv2/IPsec through strongSwan.",
		DefaultPort: 500, Inbound: true, Outbound: true, Backend: "daemon", NeedsRoot: true,
	})
	Register(Definition{
		Protocol: model.SSH, Name: "SSH", Description: "SSH tunnel server with SOCKS and UDP gateway.",
		DefaultPort: 22, Inbound: true, Outbound: true, Backend: "daemon", NeedsRoot: true,
	})
	Register(Definition{
		Protocol: model.GRE, Name: "GRE", Description: "Site-to-site GRE tunnels, optionally over IPsec.",
		DefaultPort: 0, Inbound: true, Outbound: true, Backend: "kernel", NeedsRoot: true,
		Ready:            true,
		ValidateSettings: validateGRE,
	})
	Register(Definition{
		Protocol: model.AnyTLS, Name: "AnyTLS", Description: "AnyTLS served by the patched Xray core.",
		DefaultPort: 443, Inbound: true, Outbound: true, Backend: "xray", NeedsRoot: false,
	})
	Register(Definition{
		Protocol: model.Naive, Name: "NaiveProxy", Description: "NaiveProxy served by the patched Xray core.",
		DefaultPort: 443, Inbound: true, Outbound: true, Backend: "xray", NeedsRoot: false,
	})
}

func validateOpenVPN(settings map[string]any) error {
	if port, ok := intSetting(settings, "port"); ok && (port < 1 || port > 65535) {
		return errors.New("OpenVPN port must be between 1 and 65535")
	}
	if proto, ok := settings["proto"].(string); ok {
		switch proto {
		case "", "udp", "tcp":
		default:
			return fmt.Errorf("OpenVPN proto %q must be udp or tcp", proto)
		}
	}
	return nil
}

func validateGRE(settings map[string]any) error {
	for _, key := range []string{"local", "remote"} {
		raw, ok := settings[key].(string)
		if !ok || raw == "" {
			continue
		}
		if net.ParseIP(raw) == nil {
			return fmt.Errorf("GRE %s %q is not an IP address", key, raw)
		}
	}
	if mtu, ok := intSetting(settings, "mtu"); ok && mtu != 0 && (mtu < 576 || mtu > 9000) {
		return errors.New("GRE MTU must be between 576 and 9000, or 0 to let the kernel choose")
	}
	if key, ok := intSetting(settings, "key"); ok && (key < 0 || key > 4294967295) {
		return errors.New("GRE key must fit in 32 bits")
	}
	return nil
}

func intSetting(settings map[string]any, key string) (int, bool) {
	switch v := settings[key].(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		if v != float64(int(v)) {
			return 0, false
		}
		return int(v), true
	default:
		return 0, false
	}
}
