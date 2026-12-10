package vpnui

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/util/crypto"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type legacyUser struct {
	Id              int    `gorm:"primaryKey"`
	Username        string `gorm:"uniqueIndex"`
	Password        string
	Nickname        string
	IsSuperAdmin    bool `gorm:"column:is_super_admin"`
	Permissions     int64
	IsReseller      bool `gorm:"column:is_reseller"`
	Enable          bool
	TwoFactorEnable bool   `gorm:"column:two_factor_enable"`
	TwoFactorToken  string `gorm:"column:two_factor_token"`
	LoginEpoch      int64  `gorm:"column:login_epoch"`
}

func (legacyUser) TableName() string { return "users" }

type legacyInbound struct {
	Id              int `gorm:"primaryKey"`
	UserId          int `gorm:"column:user_id"`
	Up              int64
	Down            int64
	Total           int64
	Remark          string
	Enable          bool
	ExpiryTime      int64 `gorm:"column:expiry_time"`
	Listen          string
	Port            int
	Protocol        string
	Settings        string
	StreamSettings  string `gorm:"column:stream_settings"`
	Tag             string `gorm:"uniqueIndex"`
	Sniffing        string
	SubSortIndex    int    `gorm:"column:sub_sort_index"`
	ExcludeFromSub  bool   `gorm:"column:exclude_from_sub"`
	TrafficReset    string `gorm:"column:traffic_reset"`
	TrafficResetDay int    `gorm:"column:traffic_reset_day"`
}

func (legacyInbound) TableName() string { return "inbounds" }

type legacyClientTraffic struct {
	Id           int `gorm:"primaryKey"`
	InboundId    int `gorm:"column:inbound_id"`
	Enable       bool
	Email        string `gorm:"unique"`
	Up           int64
	Down         int64
	ExpiryTime   int64 `gorm:"column:expiry_time"`
	Total        int64
	Reset        int
	ResetDay     int   `gorm:"column:reset_day"`
	ResetWeekday int   `gorm:"column:reset_weekday"`
	ResetMax     int   `gorm:"column:reset_max"`
	ResetCount   int   `gorm:"column:reset_count"`
	LastOnline   int64 `gorm:"column:last_online"`
	LastSubFetch int64 `gorm:"column:last_sub_fetch"`
}

func (legacyClientTraffic) TableName() string { return "client_traffics" }

type legacyAccount struct {
	Id                int    `gorm:"primaryKey"`
	Email             string `gorm:"uniqueIndex"`
	SubID             string `gorm:"column:sub_id"`
	UUID              string `gorm:"column:uuid"`
	VpnUsername       string `gorm:"column:vpn_username"`
	Password          string
	Auth              string
	Security          string
	Secret            string
	NaiveUsername     string `gorm:"column:naive_username"`
	TotalGB           int64  `gorm:"column:total_gb"`
	ExpiryTime        int64  `gorm:"column:expiry_time"`
	Enable            bool
	Reset             int
	LimitIP           int   `gorm:"column:limit_ip"`
	TgID              int64 `gorm:"column:tg_id"`
	Comment           string
	SpeedLimitDown    *int  `gorm:"column:speed_limit_down"`
	SpeedLimitUp      *int  `gorm:"column:speed_limit_up"`
	UserLimitOverride *int  `gorm:"column:user_limit_override"`
	CreatedAt         int64 `gorm:"autoCreateTime:milli"`
	UpdatedAt         int64 `gorm:"autoUpdateTime:milli"`
}

func (legacyAccount) TableName() string { return "accounts" }

type legacyAccountInbound struct {
	AccountId int `gorm:"primaryKey;column:account_id"`
	InboundId int `gorm:"primaryKey;column:inbound_id"`
	Slot      *int
	Flow      string
	Enable    *bool
	Extra     string
	Up        int64
	Down      int64
	AllTime   int64 `gorm:"column:all_time"`
	CreatedAt int64 `gorm:"autoCreateTime:milli"`
}

func (legacyAccountInbound) TableName() string { return "account_inbounds" }

type legacyResellerProfile struct {
	Id                  int   `gorm:"primaryKey"`
	UserId              int   `gorm:"column:user_id;uniqueIndex"`
	AllowanceBytes      int64 `gorm:"column:allowance_bytes"`
	SpentBytes          int64 `gorm:"column:spent_bytes"`
	Unlimited           bool
	DaysPerGB           int  `gorm:"column:days_per_gb"`
	MinCreateGB         int  `gorm:"column:min_create_gb"`
	MinAddGB            int  `gorm:"column:min_add_gb"`
	AllowExternalProxy  bool `gorm:"column:allow_external_proxy"`
	AllowOverview       bool `gorm:"column:allow_overview"`
	AllowOverviewManage bool `gorm:"column:allow_overview_manage"`
	CreatedBy           int  `gorm:"column:created_by"`
}

func (legacyResellerProfile) TableName() string { return "reseller_profiles" }

type legacyResellerClient struct {
	Id           int    `gorm:"primaryKey"`
	Email        string `gorm:"uniqueIndex"`
	InboundId    int    `gorm:"column:inbound_id"`
	UserId       int    `gorm:"column:user_id"`
	ChargedBytes int64  `gorm:"column:charged_bytes"`
	AllTimeBase  int64  `gorm:"column:all_time_base"`
}

func (legacyResellerClient) TableName() string { return "reseller_clients" }

type legacySetting struct {
	Key   string `gorm:"primaryKey"`
	Value string
}

func (legacySetting) TableName() string { return "settings" }

func newLegacyDB(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "vpn-ui.db")
	db, err := gorm.Open(sqlite.Open(path), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("open legacy db: %v", err)
	}
	if err := db.AutoMigrate(
		&legacyUser{}, &legacyInbound{}, &legacyClientTraffic{}, &legacyAccount{},
		&legacyAccountInbound{}, &legacyResellerProfile{}, &legacyResellerClient{}, &legacySetting{},
	); err != nil {
		t.Fatalf("migrate legacy schema: %v", err)
	}
	hash, err := crypto.HashPasswordAsBcrypt("secret")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	now := time.Now().UnixMilli()
	if err := db.Create(&[]legacyUser{
		{Id: 1, Username: "admin", Password: hash, IsSuperAdmin: true, Enable: true},
		{Id: 2, Username: "reseller", Password: hash, IsReseller: true, Enable: true},
	}).Error; err != nil {
		t.Fatalf("seed users: %v", err)
	}
	if err := db.Create(&[]legacyInbound{
		{Id: 10, UserId: 1, Remark: "vless", Port: 443, Protocol: "vless", Settings: `{"clients":[]}`, Tag: "in-443", Enable: true, SubSortIndex: 1},
		{Id: 11, UserId: 1, Remark: "wg", Port: 51820, Protocol: "wg-c", Settings: `{}`, Tag: "wg-1", Enable: true, SubSortIndex: 1},
	}).Error; err != nil {
		t.Fatalf("seed inbounds: %v", err)
	}
	if err := db.Create(&legacyClientTraffic{
		Id: 20, InboundId: 10, Enable: true, Email: "a@example.com",
		Up: 100, Down: 200, Total: 1 << 30, ExpiryTime: now + 86400000,
	}).Error; err != nil {
		t.Fatalf("seed traffic: %v", err)
	}
	speedDown, speedUp, userLimit := 100, 200, 3
	if err := db.Create(&legacyAccount{
		Id: 30, Email: "a@example.com", SubID: "sub-a", UUID: "uuid-a",
		TotalGB: 1 << 30, ExpiryTime: now + 86400000, Enable: true, LimitIP: 2,
		Comment: "customer", SpeedLimitDown: &speedDown, SpeedLimitUp: &speedUp,
		UserLimitOverride: &userLimit,
	}).Error; err != nil {
		t.Fatalf("seed account: %v", err)
	}
	slot := 0
	enabled := true
	if err := db.Create(&[]legacyAccountInbound{
		{AccountId: 30, InboundId: 10, Slot: &slot, Flow: "xtls-rprx-vision", Enable: &enabled, Extra: `{"foo":"bar"}`},
		{AccountId: 30, InboundId: 11, Slot: &slot, Enable: &enabled},
	}).Error; err != nil {
		t.Fatalf("seed memberships: %v", err)
	}
	if err := db.Create(&legacyResellerProfile{
		Id: 5, UserId: 2, AllowanceBytes: 10 << 30, SpentBytes: 1 << 30,
	}).Error; err != nil {
		t.Fatalf("seed reseller profile: %v", err)
	}
	if err := db.Create(&legacyResellerClient{
		Id: 7, Email: "a@example.com", InboundId: 10, UserId: 2, ChargedBytes: 1 << 30,
	}).Error; err != nil {
		t.Fatalf("seed reseller client: %v", err)
	}
	if err := db.Create(&[]legacySetting{
		{Key: "webBasePath", Value: "/panel/"},
		{Key: "panelVersion", Value: "1.9.4"},
	}).Error; err != nil {
		t.Fatalf("seed settings: %v", err)
	}
	return path
}

func TestMigrateFullDatabase(t *testing.T) {
	dir := t.TempDir()
	oldPath := newLegacyDB(t, dir)
	newPath := filepath.Join(dir, "v3.db")
	t.Cleanup(func() { _ = database.CloseDB() })

	report, err := Migrate(Options{OldPath: oldPath, NewPath: newPath})
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if report.OldCounts["users"] != 2 || report.OldCounts["inbounds"] != 2 {
		t.Fatalf("report old counts = %+v", report.OldCounts)
	}
	if !report.SuperAdminSet {
		t.Fatal("report says no super admin was set")
	}

	var user model.User
	if err := database.GetDB().Model(&model.User{}).Where("id = ?", 1).First(&user).Error; err != nil {
		t.Fatalf("load admin: %v", err)
	}
	if !user.IsSuperAdmin || !user.Enable {
		t.Fatalf("admin = %+v", user)
	}
	if !crypto.CheckPasswordHash(user.Password, "secret") {
		t.Fatal("bcrypt hash did not survive migration")
	}
	var reseller model.User
	if err := database.GetDB().Model(&model.User{}).Where("id = ?", 2).First(&reseller).Error; err != nil {
		t.Fatalf("load reseller: %v", err)
	}
	if !reseller.IsReseller {
		t.Fatal("reseller role was lost")
	}

	var wg model.Inbound
	if err := database.GetDB().Model(&model.Inbound{}).Where("id = ?", 11).First(&wg).Error; err != nil {
		t.Fatalf("load wg inbound: %v", err)
	}
	if wg.Protocol != model.WireGuard {
		t.Fatalf("wg-c protocol = %q, want wireguard", wg.Protocol)
	}

	var rec model.ClientRecord
	if err := database.GetDB().Model(&model.ClientRecord{}).Where("email = ?", "a@example.com").First(&rec).Error; err != nil {
		t.Fatalf("load client: %v", err)
	}
	if rec.Id != 30 || rec.SubID != "sub-a" || rec.Comment != "customer" {
		t.Fatalf("client = %+v", rec)
	}
	if rec.SpeedLimitDown == nil || *rec.SpeedLimitDown != 100 || rec.UserLimitOverride == nil || *rec.UserLimitOverride != 3 {
		t.Fatalf("limit overrides = %+v", rec)
	}
	var memberships int64
	if err := database.GetDB().Model(&model.ClientInbound{}).Where("client_id = ?", rec.Id).Count(&memberships).Error; err != nil {
		t.Fatalf("count memberships: %v", err)
	}
	if memberships != 2 {
		t.Fatalf("memberships = %d, want 2", memberships)
	}
	var link model.ClientInbound
	if err := database.GetDB().Model(&model.ClientInbound{}).
		Where("client_id = ? AND inbound_id = ?", rec.Id, 10).First(&link).Error; err != nil {
		t.Fatalf("load membership: %v", err)
	}
	if link.FlowOverride != "xtls-rprx-vision" || link.Extra != `{"foo":"bar"}` {
		t.Fatalf("membership = %+v", link)
	}
	if link.Enable == nil || !*link.Enable || link.Slot == nil || *link.Slot != 0 {
		t.Fatalf("membership flags = %+v", link)
	}

	var profile model.ResellerProfile
	if err := database.GetDB().Model(&model.ResellerProfile{}).Where("user_id = ?", 2).First(&profile).Error; err != nil {
		t.Fatalf("load profile: %v", err)
	}
	if profile.AllowanceBytes != 10<<30 || profile.SpentBytes != 1<<30 {
		t.Fatalf("profile = %+v", profile)
	}
	var owned model.ResellerClient
	if err := database.GetDB().Model(&model.ResellerClient{}).Where("email = ?", "a@example.com").First(&owned).Error; err != nil {
		t.Fatalf("load ownership: %v", err)
	}
	if owned.UserId != 2 || owned.ChargedBytes != 1<<30 {
		t.Fatalf("ownership = %+v", owned)
	}

	var basePath model.Setting
	if err := database.GetDB().Model(&model.Setting{}).Where("key = ?", "webBasePath").First(&basePath).Error; err != nil {
		t.Fatalf("load setting: %v", err)
	}
	if basePath.Value != "/panel/" {
		t.Fatalf("webBasePath = %q", basePath.Value)
	}
	var version model.Setting
	if err := database.GetDB().Model(&model.Setting{}).Where("key = ?", "panelVersion").First(&version).Error; err == nil {
		t.Fatal("source panelVersion must not overwrite the v3 version")
	}
}

func TestMigrateDryRunDoesNotCreateDatabase(t *testing.T) {
	dir := t.TempDir()
	oldPath := newLegacyDB(t, dir)
	newPath := filepath.Join(dir, "v3.db")
	report, err := Migrate(Options{OldPath: oldPath, NewPath: newPath, DryRun: true})
	if err != nil {
		t.Fatalf("Migrate dry run: %v", err)
	}
	if !report.DryRun || report.OldCounts["accounts"] != 1 {
		t.Fatalf("report = %+v", report)
	}
	if _, err := os.Stat(newPath); !os.IsNotExist(err) {
		t.Fatalf("dry run created %s", newPath)
	}
}

func TestMigrateIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	oldPath := newLegacyDB(t, dir)
	newPath := filepath.Join(dir, "v3.db")
	t.Cleanup(func() { _ = database.CloseDB() })
	if _, err := Migrate(Options{OldPath: oldPath, NewPath: newPath}); err != nil {
		t.Fatalf("first migration: %v", err)
	}
	count := func() int64 {
		var n int64
		if err := database.GetDB().Model(&model.ClientRecord{}).Count(&n).Error; err != nil {
			t.Fatalf("count clients: %v", err)
		}
		return n
	}
	before := count()
	if _, err := Migrate(Options{OldPath: oldPath, NewPath: newPath, Force: true}); err != nil {
		t.Fatalf("second migration: %v", err)
	}
	if after := count(); after != before {
		t.Fatalf("idempotent migration changed client count: %d -> %d", before, after)
	}
}

func TestMigrateDerivesClientsWithoutAccountsTable(t *testing.T) {
	dir := t.TempDir()
	oldPath := filepath.Join(dir, "vpn-ui.db")
	oldDB, err := gorm.Open(sqlite.Open(oldPath), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("open legacy db: %v", err)
	}
	if err := oldDB.AutoMigrate(&legacyUser{}, &legacyInbound{}, &legacyClientTraffic{}); err != nil {
		t.Fatalf("migrate legacy schema: %v", err)
	}
	hash, _ := crypto.HashPasswordAsBcrypt("secret")
	if err := oldDB.Create(&legacyUser{Id: 1, Username: "admin", Password: hash, IsSuperAdmin: true, Enable: true}).Error; err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := oldDB.Create(&legacyInbound{Id: 10, UserId: 1, Port: 443, Protocol: "vless", Tag: "in-443", Enable: true}).Error; err != nil {
		t.Fatalf("seed inbound: %v", err)
	}
	if err := oldDB.Create(&legacyClientTraffic{Id: 20, InboundId: 10, Enable: true, Email: "legacy@example.com", Total: 1 << 30}).Error; err != nil {
		t.Fatalf("seed traffic: %v", err)
	}
	newPath := filepath.Join(dir, "v3.db")
	t.Cleanup(func() { _ = database.CloseDB() })
	if _, err := Migrate(Options{OldPath: oldPath, NewPath: newPath}); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	var rec model.ClientRecord
	if err := database.GetDB().Model(&model.ClientRecord{}).Where("email = ?", "legacy@example.com").First(&rec).Error; err != nil {
		t.Fatalf("derived client missing: %v", err)
	}
	var memberships int64
	if err := database.GetDB().Model(&model.ClientInbound{}).Where("client_id = ?", rec.Id).Count(&memberships).Error; err != nil {
		t.Fatalf("count memberships: %v", err)
	}
	if memberships != 1 {
		t.Fatalf("memberships = %d, want 1", memberships)
	}
}
