package vpnssh

import (
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func getInbound(id int) (*model.Inbound, error) {
	db := database.GetDB()
	if db == nil {
		return nil, nil
	}
	var inbound model.Inbound
	if err := db.Model(model.Inbound{}).Where("id = ?", id).First(&inbound).Error; err != nil {
		return nil, err
	}
	return &inbound, nil
}

func accountKey(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func normUserLimitStrategy(s string) string {
	if s == "reject" {
		return "reject"
	}
	return "accept"
}

func resolveUserLimitOverride(k int, override *int) int {
	if override == nil || *override < 1 {
		return k
	}
	if k <= 0 {
		return *override
	}
	if *override < k {
		return *override
	}
	return k
}
