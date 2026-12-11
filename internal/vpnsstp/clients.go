package vpnsstp

import (
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// SyncClientsTx projects an SSTP inbound's clients into the panel's shared
// ClientRecord / ClientInbound / ClientTraffic tables so quotas, expiry,
// subscriptions and the clients page see them like any Xray client.
func SyncClientsTx(tx *gorm.DB, inbound *model.Inbound) error {
	if inbound == nil || inbound.Id <= 0 || inbound.Protocol != model.SSTP {
		return nil
	}
	settings, err := (&SstpService{}).parseSettings(inbound)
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

func disabledClientEmails() map[string]bool {
	disabled := make(map[string]bool)
	var emails []string
	database.GetDB().Model(&xray.ClientTraffic{}).
		Where("enable = ?", false).
		Pluck("email", &emails)
	for _, e := range emails {
		disabled[e] = true
	}
	return disabled
}

type Status struct {
	Inbounds int      `json:"inbounds"`
	Daemons  []string `json:"daemons"`
}

func RuntimeStatus() Status {
	svc := Default()
	status := Status{Daemons: []string{}}
	if inbounds, err := svc.GetSstpInbounds(); err == nil {
		status.Inbounds = len(inbounds)
		for _, inbound := range inbounds {
			name := sstpProcName(inbound.Id)
			if procMgr.IsRunning(name) {
				status.Daemons = append(status.Daemons, name+":running")
			} else {
				status.Daemons = append(status.Daemons, name+":stopped")
			}
		}
	}
	return status
}
