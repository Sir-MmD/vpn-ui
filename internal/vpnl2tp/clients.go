package vpnl2tp

import (
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func SyncClientsTx(tx *gorm.DB, inbound *model.Inbound) error {
	if inbound == nil || inbound.Id <= 0 || inbound.Protocol != model.L2TP {
		return nil
	}
	settings, err := (&L2tpService{}).parseSettings(inbound)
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
	if inbounds, err := svc.GetL2tpInbounds(); err == nil {
		status.Inbounds = len(inbounds)
	}
	if procMgr.IsRunning("xl2tpd") {
		status.Daemons = append(status.Daemons, "xl2tpd:running")
	} else {
		status.Daemons = append(status.Daemons, "xl2tpd:stopped")
	}
	if procMgr.IsRunning(ipsecProcName) {
		status.Daemons = append(status.Daemons, "ipsec:running")
	}
	return status
}
