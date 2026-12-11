package vpngre

import (
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// SyncClientsTx projects the GRE settings' clients[] into the v3 client
// identity tables. GRE has no native Xray clients, so without this its accounts
// would be invisible to the Clients page, quotas and traffic accounting.
//
// It is idempotent: it creates the ClientRecord/ClientInbound/ClientTraffic
// rows when missing and refreshes only the lifecycle fields (enable) when they
// already exist. up/down are never touched.
func SyncClientsTx(tx *gorm.DB, inbound *model.Inbound) error {
	if inbound == nil || inbound.Id <= 0 || inbound.Protocol != model.GRE {
		return nil
	}
	settings, err := (&GreService{}).parseSettings(inbound)
	if err != nil {
		return err
	}
	for i := range settings.Clients {
		client := settings.Clients[i]
		email := strings.TrimSpace(client.Email)
		if email == "" {
			continue
		}
		rec := model.ClientRecord{
			Email:  email,
			Enable: client.Enable,
		}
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
		ct := xray.ClientTraffic{
			InboundId: inbound.Id,
			Email:     email,
			Enable:    client.Enable,
		}
		if err := tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "email"}},
			DoUpdates: clause.AssignmentColumns([]string{"inbound_id", "enable"}),
		}).Create(&ct).Error; err != nil {
			return err
		}
	}
	return nil
}
