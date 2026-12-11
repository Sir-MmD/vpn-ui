package vpngre

import "github.com/mhsanaei/3x-ui/v3/internal/vpncharon"

// swanctlConfDir is the shared strongSwan conf.d directory. The charon process
// itself is owned by internal/vpncharon; GRE only renders its own file there.
const swanctlConfDir = vpncharon.ConfDir

// applyCoreConfigOverride is the core-config-editor hook. The v3 port has not
// ported the generic override store yet, so the generated body is used as-is.
func applyCoreConfigOverride(protocol string, inboundID int, file, body string) string {
	_, _, _, _ = protocol, inboundID, file, body
	return body
}
