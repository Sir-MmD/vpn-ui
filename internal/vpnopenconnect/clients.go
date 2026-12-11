package vpnopenconnect

import (
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func SyncClientsTx(tx *gorm.DB, inbound *model.Inbound) error {
	if inbound == nil || inbound.Id <= 0 || inbound.Protocol != model.OpenConnect {
		return nil
	}
	settings, err := (&OcservService{}).parseSettings(inbound)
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

type Status struct {
	Inbounds int      `json:"inbounds"`
	Daemons  []string `json:"daemons"`
}

func RuntimeStatus() Status {
	svc := Default()
	status := Status{Daemons: []string{}}
	if inbounds, err := svc.GetOcservInbounds(); err == nil {
		status.Inbounds = len(inbounds)
		for _, inbound := range inbounds {
			name := ocservProcName(inbound.Id)
			if procMgr.IsRunning(name) {
				status.Daemons = append(status.Daemons, name+":running")
			} else {
				status.Daemons = append(status.Daemons, name+":stopped")
			}
		}
	}
	return status
}
