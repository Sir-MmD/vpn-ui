package ssl

import (
	"errors"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

// The settings this package reads and writes, by their v3 keys. They are the same
// keys the settings service uses (internal/web/service/setting.go), but this
// package reads them directly so it never imports internal/web/service: the web
// layer will import this package, and a two-way import is not possible.
const (
	sslSettingPanelCertFile = "webCertFile"
	sslSettingPanelKeyFile  = "webKeyFile"
	sslSettingSubCertFile   = "subCertFile"
	sslSettingSubKeyFile    = "subKeyFile"
)

// sslSettingDefaults mirrors the defaults the settings service declares for these
// keys. All four are empty, which is also what an absent row means.
var sslSettingDefaults = map[string]string{
	sslSettingPanelCertFile: "",
	sslSettingPanelKeyFile:  "",
	sslSettingSubCertFile:   "",
	sslSettingSubKeyFile:    "",
}

// sslReadSetting reads one setting row, returning the declared default when the
// row does not exist yet.
func sslReadSetting(key string) (string, error) {
	db := database.GetDB()
	if db == nil {
		return "", errors.New("ssl: settings database is not initialised")
	}
	var setting model.Setting
	err := db.Model(model.Setting{}).Where("key = ?", key).First(&setting).Error
	if database.IsNotFound(err) {
		if def, ok := sslSettingDefaults[key]; ok {
			return def, nil
		}
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return setting.Value, nil
}

// sslWriteSetting creates or updates one setting row, the same way
// SettingService.saveSetting does.
func sslWriteSetting(key, value string) error {
	db := database.GetDB()
	if db == nil {
		return errors.New("ssl: settings database is not initialised")
	}
	var setting model.Setting
	err := db.Model(model.Setting{}).Where("key = ?", key).First(&setting).Error
	if database.IsNotFound(err) {
		return db.Create(&model.Setting{Key: key, Value: value}).Error
	}
	if err != nil {
		return err
	}
	setting.Key = key
	setting.Value = value
	return db.Save(&setting).Error
}
