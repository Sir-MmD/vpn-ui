// Package vpnui migrates a vpn-ui (3x-ui 2.9.3 lineage) SQLite database into
// the 3x-ui v3 schema used by the v3 port.
//
// The migration is deliberately read-through-maps rather than struct scans: a
// vpn-ui database may predate any individual column, and selecting a missing
// column would fail the whole table. The mapper reads whatever columns exist
// and fills the v3 model with defaults for the rest.
package vpnui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/config"
	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

// Options controls one migration run.
type Options struct {
	OldPath string
	NewPath string
	// DryRun reads the old database and reports what would move without creating
	// or writing the new database.
	DryRun bool
	// Force allows an existing new database to be opened and migrated into. The
	// migration is idempotent (inserts only), but production callers should make
	// the operator opt in.
	Force bool
}

// Report is the migration's result. Counts are rows read from the old database;
// NewCounts are rows found in the new database after the run.
type Report struct {
	OldPath       string         `json:"oldPath"`
	NewPath       string         `json:"newPath"`
	DryRun        bool           `json:"dryRun"`
	OldCounts     map[string]int `json:"oldCounts"`
	NewCounts     map[string]int `json:"newCounts"`
	Inserted      map[string]int `json:"inserted"`
	Warnings      []string       `json:"warnings"`
	SuperAdminSet bool           `json:"superAdminSet"`
}

// Migrate runs the vpn-ui -> v3 migration.
func Migrate(opts Options) (*Report, error) {
	if strings.TrimSpace(opts.OldPath) == "" {
		return nil, errors.New("old database path is required")
	}
	if !opts.DryRun && strings.TrimSpace(opts.NewPath) == "" {
		return nil, errors.New("new database path is required")
	}
	if _, err := os.Stat(opts.OldPath); err != nil {
		return nil, fmt.Errorf("open old database: %w", err)
	}
	if config.GetDBKind() == "postgres" {
		return nil, errors.New("vpn-ui migration currently targets SQLite; unset XUI_DB_TYPE=postgres")
	}

	oldDB, err := gorm.Open(sqlite.Open("file:"+opts.OldPath+"?mode=ro"), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		return nil, fmt.Errorf("open old database: %w", err)
	}
	defer func() {
		if sqlDB, err := oldDB.DB(); err == nil {
			_ = sqlDB.Close()
		}
	}()

	tables, err := readLegacyTables(oldDB)
	if err != nil {
		return nil, err
	}
	report := &Report{
		OldPath:   opts.OldPath,
		NewPath:   opts.NewPath,
		DryRun:    opts.DryRun,
		OldCounts: tables.counts(),
		Inserted:  map[string]int{},
	}
	if len(tables.Users) == 0 {
		return nil, errors.New("old database has no users; is this a vpn-ui database?")
	}

	if opts.DryRun {
		return report, nil
	}

	if !opts.Force {
		if _, err := os.Stat(opts.NewPath); err == nil {
			return nil, fmt.Errorf("new database %s already exists; pass Force (or -force) to migrate into it", opts.NewPath)
		}
	}
	if err := os.MkdirAll(filepath.Dir(opts.NewPath), 0o700); err != nil {
		return nil, fmt.Errorf("create database directory: %w", err)
	}
	if err := database.InitDB(opts.NewPath); err != nil {
		return nil, fmt.Errorf("initialize new database: %w", err)
	}

	newDB := database.GetDB()
	err = newDB.Transaction(func(tx *gorm.DB) error {
		superSet, err := migrateUsers(tx, tables, report)
		if err != nil {
			return err
		}
		report.SuperAdminSet = superSet
		if err := migrateInbounds(tx, tables, report); err != nil {
			return err
		}
		if err := migrateClientTraffics(tx, tables, report); err != nil {
			return err
		}
		if err := migrateAccounts(tx, tables, report); err != nil {
			return err
		}
		if err := migrateResellers(tx, tables, report); err != nil {
			return err
		}
		if err := migrateSettings(tx, tables, report); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return report, err
	}
	if err := verify(newDB, report); err != nil {
		return report, err
	}
	return report, nil
}

type legacyTables struct {
	Users            []map[string]any
	Inbounds         []map[string]any
	ClientTraffics   []map[string]any
	Accounts         []map[string]any
	AccountInbounds  []map[string]any
	ResellerProfiles []map[string]any
	ResellerClients  []map[string]any
	Settings         []map[string]any
	InboundClientIPs []map[string]any
}

func (t legacyTables) counts() map[string]int {
	return map[string]int{
		"users":             len(t.Users),
		"inbounds":          len(t.Inbounds),
		"client_traffics":   len(t.ClientTraffics),
		"accounts":          len(t.Accounts),
		"account_inbounds":  len(t.AccountInbounds),
		"reseller_profiles": len(t.ResellerProfiles),
		"reseller_clients":  len(t.ResellerClients),
		"settings":          len(t.Settings),
	}
}

func readLegacyTables(db *gorm.DB) (legacyTables, error) {
	var out legacyTables
	for _, item := range []struct {
		name string
		dst  *[]map[string]any
	}{
		{"users", &out.Users},
		{"inbounds", &out.Inbounds},
		{"client_traffics", &out.ClientTraffics},
		{"accounts", &out.Accounts},
		{"account_inbounds", &out.AccountInbounds},
		{"reseller_profiles", &out.ResellerProfiles},
		{"reseller_clients", &out.ResellerClients},
		{"settings", &out.Settings},
		{"inbound_client_ips", &out.InboundClientIPs},
	} {
		if !db.Migrator().HasTable(item.name) {
			continue
		}
		if err := db.Table(item.name).Find(item.dst).Error; err != nil {
			return out, fmt.Errorf("read %s: %w", item.name, err)
		}
	}
	return out, nil
}

func migrateUsers(tx *gorm.DB, tables legacyTables, report *Report) (bool, error) {
	var superAdmin bool
	for _, row := range tables.Users {
		id := asInt(row["id"])
		username := strings.TrimSpace(asString(row["username"]))
		if id <= 0 || username == "" {
			continue
		}
		enable := true
		if _, ok := row["enable"]; ok {
			enable = asBool(row["enable"])
		}
		isSuper := asBool(row["is_super_admin"])
		if isSuper && !asBool(row["is_reseller"]) {
			superAdmin = true
		}
		user := model.User{
			Id:              id,
			Username:        username,
			Password:        asString(row["password"]),
			LoginEpoch:      asInt64(row["login_epoch"]),
			Nickname:        asString(row["nickname"]),
			IsSuperAdmin:    isSuper,
			Permissions:     model.Permission(asInt64(row["permissions"])),
			IsReseller:      asBool(row["is_reseller"]),
			Enable:          enable,
			TwoFactorEnable: asBool(row["two_factor_enable"]),
			TwoFactorToken:  asString(row["two_factor_token"]),
		}
		if err := insertIgnoringExisting(tx, &user); err != nil {
			return false, fmt.Errorf("insert user %q: %w", username, err)
		}
		// Enable has a gorm default of 1, so a zero value is omitted on insert.
		if !enable {
			if err := tx.Model(&model.User{}).Where("id = ?", id).Update("enable", false).Error; err != nil {
				return false, err
			}
		}
		report.Inserted["users"]++
	}

	// No explicit super admin in the source (pre-multi-admin or a hand-edited
	// backup): promote the first non-reseller account so the panel stays
	// manageable.
	if !superAdmin {
		var first model.User
		err := tx.Model(&model.User{}).Where("is_reseller = ?", false).Order("id asc").First(&first).Error
		if err == nil {
			if err := tx.Model(&model.User{}).Where("id = ?", first.Id).
				Updates(map[string]any{"is_super_admin": true, "enable": true}).Error; err != nil {
				return false, err
			}
			report.Warnings = append(report.Warnings, fmt.Sprintf("source had no super admin; promoted user %q (id %d)", first.Username, first.Id))
			superAdmin = true
		}
	}
	return superAdmin, nil
}

func migrateInbounds(tx *gorm.DB, tables legacyTables, report *Report) error {
	for _, row := range tables.Inbounds {
		id := asInt(row["id"])
		if id <= 0 {
			continue
		}
		tag := strings.TrimSpace(asString(row["tag"]))
		if tag == "" {
			tag = fmt.Sprintf("inbound-%d", id)
		}
		subSort := asInt(row["sub_sort_index"])
		if subSort == 0 {
			subSort = 1
		}
		inbound := model.Inbound{
			Id:                   id,
			UserId:               asInt(row["user_id"]),
			Up:                   asInt64(row["up"]),
			Down:                 asInt64(row["down"]),
			Total:                asInt64(row["total"]),
			Remark:               asString(row["remark"]),
			SubSortIndex:         subSort,
			ExcludeFromSub:       asBool(row["exclude_from_sub"]),
			Enable:               asBoolDefault(row, "enable", true),
			ExpiryTime:           asInt64(row["expiry_time"]),
			TrafficReset:         asStringDefault(row, "traffic_reset", "never"),
			TrafficResetDay:      asIntDefault(row, "traffic_reset_day", 1),
			LastTrafficResetTime: asInt64(row["last_traffic_reset_time"]),
			Listen:               asString(row["listen"]),
			Port:                 asInt(row["port"]),
			Protocol:             model.Protocol(mapProtocol(asString(row["protocol"]))),
			Settings:             asString(row["settings"]),
			StreamSettings:       asString(row["stream_settings"]),
			Tag:                  tag,
			Sniffing:             asString(row["sniffing"]),
		}
		if err := insertIgnoringExisting(tx, &inbound); err != nil {
			return fmt.Errorf("insert inbound %d: %w", id, err)
		}
		report.Inserted["inbounds"]++
	}
	return nil
}

func mapProtocol(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "wg-c":
		return "wireguard"
	case "awg":
		return "amneziawg"
	case "hysteria2":
		// v3 models Hysteria v1/v2 behind one protocol slug.
		return "hysteria"
	default:
		return p
	}
}

func migrateClientTraffics(tx *gorm.DB, tables legacyTables, report *Report) error {
	for _, row := range tables.ClientTraffics {
		email := strings.TrimSpace(asString(row["email"]))
		if email == "" {
			continue
		}
		ct := xray.ClientTraffic{
			Id:           asInt(row["id"]),
			InboundId:    asInt(row["inbound_id"]),
			Enable:       asBoolDefault(row, "enable", true),
			Email:        email,
			Up:           asInt64(row["up"]),
			Down:         asInt64(row["down"]),
			ExpiryTime:   asInt64(row["expiry_time"]),
			Total:        asInt64(row["total"]),
			Reset:        asIntDefault(row, "reset", 0),
			ResetDay:     asIntDefault(row, "reset_day", 0),
			ResetWeekday: asIntDefault(row, "reset_weekday", 0),
			ResetMax:     asIntDefault(row, "reset_max", 0),
			ResetCount:   asIntDefault(row, "reset_count", 0),
			LastOnline:   asInt64(row["last_online"]),
			LastSubFetch: asInt64(row["last_sub_fetch"]),
		}
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&ct).Error; err != nil {
			return fmt.Errorf("insert client traffic %q: %w", email, err)
		}
		report.Inserted["client_traffics"]++
	}
	return nil
}

func migrateAccounts(tx *gorm.DB, tables legacyTables, report *Report) error {
	// Accounts are the authoritative identity in vpn-ui 1.9.x. If the table is
	// missing (older fork or a 2.9.3 database), derive records from traffic rows.
	accountEmails := make(map[string]int, len(tables.Accounts))
	for _, row := range tables.Accounts {
		accountID := asInt(row["id"])
		email := strings.TrimSpace(asString(row["email"]))
		if accountID <= 0 || email == "" {
			continue
		}
		rec := model.ClientRecord{
			Id:                accountID,
			Email:             email,
			SubID:             asString(row["sub_id"]),
			UUID:              asString(row["uuid"]),
			Password:          asString(row["password"]),
			Auth:              asString(row["auth"]),
			Security:          asString(row["security"]),
			VpnUsername:       asString(row["vpn_username"]),
			NaiveUsername:     asString(row["naive_username"]),
			SpeedLimitDown:    asPtrInt(row["speed_limit_down"]),
			SpeedLimitUp:      asPtrInt(row["speed_limit_up"]),
			UserLimitOverride: asPtrInt(row["user_limit_override"]),
			Secret:            asString(row["secret"]),
			LimitIP:           asInt(row["limit_ip"]),
			TotalGB:           asInt64(row["total_gb"]),
			ExpiryTime:        asInt64(row["expiry_time"]),
			Enable:            asBoolDefault(row, "enable", true),
			TgID:              asInt64(row["tg_id"]),
			Comment:           asString(row["comment"]),
			Reset:             asIntDefault(row, "reset", 0),
			TrafficReset:      asStringDefault(row, "traffic_reset", "never"),
			TrafficResetDay:   asIntDefault(row, "traffic_reset_day", 1),
			CreatedAt:         asInt64(row["created_at"]),
			UpdatedAt:         asInt64(row["updated_at"]),
		}
		recID, err := upsertClientRecord(tx, &rec)
		if err != nil {
			return fmt.Errorf("insert account %q: %w", email, err)
		}
		accountEmails[strings.ToLower(email)] = recID
		report.Inserted["accounts"]++
	}

	// Memberships are keyed by the OLD account id. Resolve it to the record id
	// chosen above (normally the same id).
	for _, row := range tables.AccountInbounds {
		oldAccountID := asInt(row["account_id"])
		inboundID := asInt(row["inbound_id"])
		if oldAccountID <= 0 || inboundID <= 0 {
			continue
		}
		recID := oldAccountID
		if id, ok := accountEmailsByOldID(tables, oldAccountID, accountEmails); ok {
			recID = id
		}
		link := model.ClientInbound{
			ClientId:     recID,
			InboundId:    inboundID,
			FlowOverride: asString(row["flow"]),
			Slot:         asPtrInt(row["slot"]),
			Enable:       asPtrBool(row["enable"]),
			Extra:        asString(row["extra"]),
			CreatedAt:    asInt64(row["created_at"]),
		}
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&link).Error; err != nil {
			return fmt.Errorf("insert membership %d/%d: %w", recID, inboundID, err)
		}
		report.Inserted["account_inbounds"]++
	}

	// Ensure every traffic email has a record and a membership, even when the
	// accounts table is absent or a client was created outside it.
	for _, row := range tables.ClientTraffics {
		email := strings.TrimSpace(asString(row["email"]))
		inboundID := asInt(row["inbound_id"])
		if email == "" || inboundID <= 0 {
			continue
		}
		recID, ok := accountEmails[strings.ToLower(email)]
		if !ok {
			rec := model.ClientRecord{
				Email:      email,
				TotalGB:    asInt64(row["total"]),
				ExpiryTime: asInt64(row["expiry_time"]),
				Enable:     asBoolDefault(row, "enable", true),
				Reset:      asIntDefault(row, "reset", 0),
			}
			var err error
			recID, err = upsertClientRecord(tx, &rec)
			if err != nil {
				return fmt.Errorf("derive client %q: %w", email, err)
			}
			accountEmails[strings.ToLower(email)] = recID
			report.Inserted["clients_derived"]++
		}
		link := model.ClientInbound{ClientId: recID, InboundId: inboundID}
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&link).Error; err != nil {
			return fmt.Errorf("derive membership %d/%d: %w", recID, inboundID, err)
		}
	}
	return nil
}

// accountEmailsByOldID maps a legacy account id to the ClientRecord id actually
// used. Because upsertClientRecord preserves ids when possible, this is usually
// an identity; the indirection keeps a collision from orphaning a membership.
func accountEmailsByOldID(tables legacyTables, oldID int, byEmail map[string]int) (int, bool) {
	for _, row := range tables.Accounts {
		if asInt(row["id"]) != oldID {
			continue
		}
		id, ok := byEmail[strings.ToLower(strings.TrimSpace(asString(row["email"])))]
		return id, ok
	}
	return 0, false
}

// upsertClientRecord inserts a record, preserving the source id when it is
// free. If the email already exists, its id wins. A false Enable is forced
// after insert because the column has a gorm default of true.
func upsertClientRecord(tx *gorm.DB, rec *model.ClientRecord) (int, error) {
	var existing model.ClientRecord
	err := tx.Model(&model.ClientRecord{}).Where("email = ?", rec.Email).First(&existing).Error
	if err == nil {
		// Keep the account fields current on a re-run without changing the id.
		return existing.Id, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return 0, err
	}
	if rec.Id > 0 {
		err = tx.Clauses(clause.OnConflict{DoNothing: true}).Create(rec).Error
		if err != nil {
			return 0, err
		}
		if rec.Id > 0 {
			// OnConflict may have skipped because the id is taken by a different
			// email; fall back to the row with this email, then to an auto id.
			var byID model.ClientRecord
			if e := tx.Model(&model.ClientRecord{}).Where("id = ?", rec.Id).First(&byID).Error; e == nil {
				if strings.EqualFold(byID.Email, rec.Email) {
					return finishClientRecord(tx, &byID, rec.Enable)
				}
			}
		}
	}
	// Auto id (either the source had none or the id was taken).
	rec.Id = 0
	if err := tx.Create(rec).Error; err != nil {
		return 0, err
	}
	return finishClientRecord(tx, rec, rec.Enable)
}

func finishClientRecord(tx *gorm.DB, rec *model.ClientRecord, enable bool) (int, error) {
	if !enable {
		if err := tx.Model(&model.ClientRecord{}).Where("id = ?", rec.Id).Update("enable", false).Error; err != nil {
			return 0, err
		}
	}
	return rec.Id, nil
}

func migrateResellers(tx *gorm.DB, tables legacyTables, report *Report) error {
	for _, row := range tables.ResellerProfiles {
		profile := model.ResellerProfile{
			Id:                  asInt(row["id"]),
			UserId:              asInt(row["user_id"]),
			AllowanceBytes:      asInt64(row["allowance_bytes"]),
			SpentBytes:          asInt64(row["spent_bytes"]),
			Unlimited:           asBool(row["unlimited"]),
			DaysPerGB:           asInt(row["days_per_gb"]),
			MinCreateGB:         asInt(row["min_create_gb"]),
			MinAddGB:            asInt(row["min_add_gb"]),
			AllowExternalProxy:  asBool(row["allow_external_proxy"]),
			AllowOverview:       asBool(row["allow_overview"]),
			AllowOverviewManage: asBool(row["allow_overview_manage"]),
			CreatedBy:           asInt(row["created_by"]),
		}
		if profile.UserId <= 0 {
			continue
		}
		if err := insertIgnoringExisting(tx, &profile); err != nil {
			return fmt.Errorf("insert reseller profile: %w", err)
		}
		if err := tx.Model(&model.User{}).Where("id = ?", profile.UserId).Update("is_reseller", true).Error; err != nil {
			return err
		}
		report.Inserted["reseller_profiles"]++
	}
	for _, row := range tables.ResellerClients {
		email := strings.TrimSpace(asString(row["email"]))
		if email == "" {
			continue
		}
		owned := model.ResellerClient{
			Id:           asInt(row["id"]),
			Email:        email,
			InboundId:    asInt(row["inbound_id"]),
			UserId:       asInt(row["user_id"]),
			ChargedBytes: asInt64(row["charged_bytes"]),
			AllTimeBase:  asInt64(row["all_time_base"]),
		}
		if err := insertIgnoringExisting(tx, &owned); err != nil {
			return fmt.Errorf("insert reseller client %q: %w", email, err)
		}
		report.Inserted["reseller_clients"]++
	}
	return nil
}

var skippedSettings = map[string]bool{
	"panelVersion": true,
	"xrayVersion":  true,
	"dbVersion":    true,
}

func migrateSettings(tx *gorm.DB, tables legacyTables, report *Report) error {
	for _, row := range tables.Settings {
		key := strings.TrimSpace(asString(row["key"]))
		if key == "" || skippedSettings[key] {
			continue
		}
		setting := model.Setting{Key: key, Value: asString(row["value"])}
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&setting).Error; err != nil {
			return fmt.Errorf("insert setting %q: %w", key, err)
		}
		report.Inserted["settings"]++
	}
	return nil
}

func insertIgnoringExisting(tx *gorm.DB, value any) error {
	return tx.Clauses(clause.OnConflict{DoNothing: true}).Create(value).Error
}

func verify(db *gorm.DB, report *Report) error {
	counts := map[string]int{}
	for key, mdl := range map[string]any{
		"users":             &model.User{},
		"inbounds":          &model.Inbound{},
		"client_traffics":   &xray.ClientTraffic{},
		"clients":           &model.ClientRecord{},
		"client_inbounds":   &model.ClientInbound{},
		"reseller_profiles": &model.ResellerProfile{},
		"reseller_clients":  &model.ResellerClient{},
	} {
		var n int64
		if err := db.Model(mdl).Count(&n).Error; err != nil {
			return fmt.Errorf("verify %s: %w", key, err)
		}
		counts[key] = int(n)
	}
	report.NewCounts = counts
	if report.OldCounts["users"] > 0 && counts["users"] == 0 {
		return errors.New("verification failed: no users in the new database")
	}
	if report.OldCounts["accounts"] > 0 && counts["clients"] == 0 {
		return errors.New("verification failed: accounts were not migrated")
	}
	return nil
}

// --- map helpers ----------------------------------------------------------------

func asString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case []byte:
		return string(x)
	case fmt.Stringer:
		return x.String()
	default:
		return fmt.Sprint(x)
	}
}

func asInt64(v any) int64 {
	switch x := v.(type) {
	case nil:
		return 0
	case int:
		return int64(x)
	case int64:
		return x
	case int32:
		return int64(x)
	case uint64:
		return int64(x)
	case float64:
		return int64(x)
	case bool:
		if x {
			return 1
		}
		return 0
	case []byte:
		n, _ := strconv.ParseInt(string(x), 10, 64)
		return n
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n
	default:
		n, _ := strconv.ParseInt(fmt.Sprint(x), 10, 64)
		return n
	}
}

func asInt(v any) int { return int(asInt64(v)) }

func asBool(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case int:
		return x != 0
	case int64:
		return x != 0
	case float64:
		return x != 0
	case []byte:
		return parseBool(string(x))
	case string:
		return parseBool(x)
	default:
		return false
	}
}

func parseBool(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "t", "yes", "y", "on":
		return true
	default:
		return false
	}
}

func asBoolDefault(row map[string]any, key string, fallback bool) bool {
	v, ok := row[key]
	if !ok || v == nil {
		return fallback
	}
	return asBool(v)
}

func asIntDefault(row map[string]any, key string, fallback int) int {
	v, ok := row[key]
	if !ok || v == nil {
		return fallback
	}
	return asInt(v)
}

func asStringDefault(row map[string]any, key, fallback string) string {
	v := strings.TrimSpace(asString(row[key]))
	if v == "" {
		return fallback
	}
	return v
}

func asPtrInt(v any) *int {
	if v == nil {
		return nil
	}
	n := asInt(v)
	return &n
}

func asPtrBool(v any) *bool {
	if v == nil {
		return nil
	}
	b := asBool(v)
	return &b
}
