package vpnssh

import (
	"sync"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var (
	defaultOnce sync.Once
	defaultSvc  *SshService
)

func Default() *SshService {
	defaultOnce.Do(func() { defaultSvc = &SshService{} })
	return defaultSvc
}

func Init() {
	Default().InitSsh()
}

func Reconcile() error {
	svc := Default()
	if err := svc.RestartServices(); err != nil {
		return err
	}
	svc.KillDisabledSessions()
	return nil
}

// SyncClientsTx projects SSH accounts into the shared client tables so quotas,
// expiry, subscriptions and the clients page see them like any other protocol.
func SyncClientsTx(tx *gorm.DB, inbound *model.Inbound) error {
	if inbound == nil || inbound.Id <= 0 || inbound.Protocol != model.SSH {
		return nil
	}
	settings, err := (&SshService{}).parseSettings(inbound)
	if err != nil {
		return err
	}
	for i := range settings.Clients {
		client := settings.Clients[i]
		if client.ID == "" || client.Email == "" {
			continue
		}
		rec := model.ClientRecord{Email: client.Email, Enable: client.Enable}
		if err := tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "email"}},
			DoUpdates: clause.AssignmentColumns([]string{"enable"}),
		}).Create(&rec).Error; err != nil {
			return err
		}
		var stored model.ClientRecord
		if err := tx.Select("id").Where("email = ?", client.Email).First(&stored).Error; err != nil {
			return err
		}
		link := model.ClientInbound{ClientId: stored.Id, InboundId: inbound.Id}
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&link).Error; err != nil {
			return err
		}
		ct := xray.ClientTraffic{InboundId: inbound.Id, Email: client.Email, Enable: client.Enable}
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
	if inbounds, err := svc.GetSshInbounds(); err == nil {
		status.Inbounds = len(inbounds)
	}
	if svc.AnyRunning() {
		status.Daemons = append(status.Daemons, "ssh:running")
	} else {
		status.Daemons = append(status.Daemons, "ssh:stopped")
	}
	return status
}

// InboundTags returns id -> tag for the traffic job's inbound aggregation.
func InboundTags() map[int]string {
	out := map[int]string{}
	db := database.GetDB()
	if db == nil {
		return out
	}
	var inbounds []*model.Inbound
	if err := db.Model(&model.Inbound{}).Where("protocol = ?", model.SSH).Find(&inbounds).Error; err == nil {
		for _, inbound := range inbounds {
			out[inbound.Id] = inbound.Tag
		}
	}
	return out
}
