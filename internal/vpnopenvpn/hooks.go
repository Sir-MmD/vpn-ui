package vpnopenvpn

import (
	"crypto/subtle"
	"os"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

// HandleAuth is the panel-side `auth-user-pass-verify` hook. OpenVPN writes the
// username and password to a file (via-file) and expects exit 0 to accept.
func HandleAuth(args []string) int {
	if len(args) < 2 {
		logger.Warning("openvpn-auth: expected <inbound_id> <cred_file>")
		return 1
	}
	inboundID, err := strconv.Atoi(args[0])
	if err != nil {
		logger.Warning("openvpn-auth: invalid inbound id:", args[0])
		return 1
	}
	data, err := os.ReadFile(args[1])
	if err != nil {
		logger.Warning("openvpn-auth: read credentials:", err)
		return 1
	}
	lines := strings.SplitN(strings.TrimRight(string(data), "\r\n"), "\n", 2)
	if len(lines) < 2 {
		logger.Warning("openvpn-auth: credentials file has no password line")
		return 1
	}
	username := strings.TrimSpace(lines[0])
	password := strings.TrimRight(lines[1], "\r")
	if username == "" {
		return 1
	}

	var inbound model.Inbound
	if err := database.GetDB().Where("id = ?", inboundID).First(&inbound).Error; err != nil {
		logger.Warning("openvpn-auth: load inbound:", err)
		return 1
	}
	settings, err := (&OpenVpnService{}).parseSettings(&inbound)
	if err != nil {
		logger.Warning("openvpn-auth: parse settings:", err)
		return 1
	}
	for i := range settings.Clients {
		client := settings.Clients[i]
		if client.ID != username {
			continue
		}
		if !client.Enable {
			return 1
		}
		if subtle.ConstantTimeCompare([]byte(client.Password), []byte(password)) != 1 {
			return 1
		}
		// A client_traffics row can disable the account for quota/expiry without
		// rewriting the inbound settings, so honour it here too.
		if client.Email != "" {
			var ct xray.ClientTraffic
			if err := database.GetDB().Where("email = ?", client.Email).First(&ct).Error; err == nil && !ct.Enable {
				return 1
			}
		}
		return 0
	}
	return 1
}

// HandleConnect is the `client-connect` hook. Single-device accounts get their
// address from a static client-config-dir entry, so there is nothing to do.
// Dynamic multi-device leases land with the accounting phase.
func HandleConnect(args []string) int {
	return 0
}

// HandleDisconnect is the `client-disconnect` hook; accounting is a later phase.
func HandleDisconnect(args []string) int {
	return 0
}
