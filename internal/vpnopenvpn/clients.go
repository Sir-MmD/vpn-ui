package vpnopenvpn

import (
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// SyncClientsTx projects OpenVPN's settings clients into the v3 identity and
// traffic tables, so they appear in Clients, can carry quotas, and receive
// per-client traffic. Idempotent; never touches accumulated up/down.
func SyncClientsTx(tx *gorm.DB, inbound *model.Inbound) error {
	if inbound == nil || inbound.Id <= 0 || inbound.Protocol != model.OpenVPN {
		return nil
	}
	settings, err := (&OpenVpnService{}).parseSettings(inbound)
	if err != nil {
		return err
	}
	for i := range settings.Clients {
		client := settings.Clients[i]
		email := strings.TrimSpace(client.Email)
		if email == "" {
			continue
		}
		rec := model.ClientRecord{Email: email, Enable: client.Enable}
		if err := tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "email"}},
			DoUpdates: clause.AssignmentColumns([]string{"enable"}),
		}).Create(&rec).Error; err != nil {
			return err
		}
		var stored model.ClientRecord
		if err := tx.Select("id").Where("email = ?", email).First(&stored).Error; err != nil {
			return err
		}
		link := model.ClientInbound{ClientId: stored.Id, InboundId: inbound.Id}
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&link).Error; err != nil {
			return err
		}
		ct := xray.ClientTraffic{InboundId: inbound.Id, Email: email, Enable: client.Enable}
		if err := tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "email"}},
			DoUpdates: clause.AssignmentColumns([]string{"inbound_id", "enable"}),
		}).Create(&ct).Error; err != nil {
			return err
		}
	}
	return nil
}

// Status is the API-visible OpenVPN runtime state.
type Status struct {
	Inbounds   int      `json:"inbounds"`
	Transports []string `json:"transports"`
}

func RuntimeStatus() Status {
	svc := Default()
	status := Status{Transports: []string{}}
	if inbounds, err := svc.GetOpenVpnInbounds(); err == nil {
		status.Inbounds = len(inbounds)
		for _, inbound := range inbounds {
			for _, proto := range []string{"udp", "tcp"} {
				name := ovpnProcName(inbound.Id, proto)
				if procMgr.IsRunning(name) {
					status.Transports = append(status.Transports, name+":running")
				} else {
					status.Transports = append(status.Transports, name+":stopped")
				}
			}
		}
	}
	return status
}
