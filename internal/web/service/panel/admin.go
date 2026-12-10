package panel

import (
	"errors"
	"fmt"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/util/crypto"

	"gorm.io/gorm"
)

// AdminService is the CRUD behind the Admins page. Every method is reachable
// only by a super admin (enforced at the route), so it does not re-check the
// caller's role; it does enforce the invariants that keep the panel recoverable.
type AdminService struct{}

var (
	ErrAdminUsernameTaken = errors.New("that username is already taken")
	ErrAdminNotFound      = errors.New("admin not found")
	ErrLastSuperAdmin     = errors.New("this is the only super admin; promote another one first")
)

// AdminView is an admin as shown to the UI. It keeps the password hash and TOTP
// secret out of JSON and carries permission slugs instead of raw bits.
type AdminView struct {
	Id              int      `json:"id"`
	Username        string   `json:"username"`
	Nickname        string   `json:"nickname"`
	IsSuperAdmin    bool     `json:"isSuperAdmin"`
	Enable          bool     `json:"enable"`
	TwoFactorEnable bool     `json:"twoFactorEnable"`
	Permissions     []string `json:"permissions"`
	InboundCount    int64    `json:"inboundCount"`
	InboundIds      []int    `json:"inboundIds"`
}

func toAdminView(u *model.User, inboundCount int64, inboundIds []int) AdminView {
	if inboundIds == nil {
		inboundIds = []int{}
	}
	return AdminView{
		Id:              u.Id,
		Username:        u.Username,
		Nickname:        u.Nickname,
		IsSuperAdmin:    u.IsSuperAdmin,
		Enable:          u.Enable,
		TwoFactorEnable: u.TwoFactorEnable,
		Permissions:     u.Permissions.Slugs(),
		InboundCount:    inboundCount,
		InboundIds:      inboundIds,
	}
}

// GetAdmins lists every admin, excluding resellers (they have their own page).
func (s *AdminService) GetAdmins() ([]AdminView, error) {
	db := database.GetDB()
	var users []*model.User
	if err := db.Model(&model.User{}).Where("is_reseller = ?", false).
		Order("id asc").Find(&users).Error; err != nil {
		return nil, err
	}

	type countRow struct {
		UserId int
		N      int64
	}
	var rows []countRow
	if err := db.Model(&model.Inbound{}).
		Select("user_id as user_id, count(*) as n").Group("user_id").Scan(&rows).Error; err != nil {
		return nil, err
	}
	counts := make(map[int]int64, len(rows))
	for _, r := range rows {
		counts[r.UserId] = r.N
	}

	var grants []model.InboundAccess
	if err := db.Model(&model.InboundAccess{}).Find(&grants).Error; err != nil {
		return nil, err
	}
	byUser := make(map[int][]int, len(users))
	for _, g := range grants {
		byUser[g.UserId] = append(byUser[g.UserId], g.InboundId)
	}

	out := make([]AdminView, 0, len(users))
	for _, u := range users {
		out = append(out, toAdminView(u, counts[u.Id], byUser[u.Id]))
	}
	return out, nil
}

// GetAdmin returns one admin, excluding resellers.
func (s *AdminService) GetAdmin(id int) (*AdminView, error) {
	db := database.GetDB()
	var user model.User
	if err := db.Model(&model.User{}).Where("id = ? AND is_reseller = ?", id, false).First(&user).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrAdminNotFound
		}
		return nil, err
	}
	ids, err := s.InboundIdsFor(id)
	if err != nil {
		return nil, err
	}
	var count int64
	if err := db.Model(&model.Inbound{}).Where("user_id = ?", id).Count(&count).Error; err != nil {
		return nil, err
	}
	view := toAdminView(&user, count, ids)
	return &view, nil
}

// GetAdminUser returns the raw user row, for middleware/session callers.
func (s *AdminService) GetAdminUser(id int) (*model.User, error) {
	db := database.GetDB()
	var user model.User
	if err := db.Model(&model.User{}).Where("id = ?", id).First(&user).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrAdminNotFound
		}
		return nil, err
	}
	return &user, nil
}

// AdminSpec is the mutable shape of an admin as the Admins page submits it.
// Password empty on update means "keep the existing one".
type AdminSpec struct {
	Username     string
	Password     string
	Nickname     string
	Permissions  model.Permission
	Enable       bool
	IsSuperAdmin bool
	// InboundIds is the exact set of inbounds this admin may see. Empty is a
	// legitimate state and must not be read as "leave alone".
	InboundIds []int
}

func normalizeUsername(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func (s *AdminService) usernameTaken(db *gorm.DB, username string, exceptId int) (bool, error) {
	var n int64
	q := db.Model(&model.User{}).Where("username = ?", username)
	if exceptId > 0 {
		q = q.Where("id != ?", exceptId)
	}
	if err := q.Count(&n).Error; err != nil {
		return false, err
	}
	return n > 0, nil
}

// AddAdmin creates an admin. Password is required and always bcrypt-hashed.
func (s *AdminService) AddAdmin(spec AdminSpec) (*model.User, error) {
	spec.Username = normalizeUsername(spec.Username)
	if spec.Username == "" {
		return nil, errors.New("username is required")
	}
	if len(spec.Username) > MaxUsernameLength {
		return nil, fmt.Errorf("username can not be longer than %d bytes", MaxUsernameLength)
	}
	if spec.Password == "" {
		return nil, errors.New("password is required")
	}
	// A super admin is never created through this path: promotion is a separate,
	// deliberate act (UpdateAdmin), so a misfiled create cannot mint one.
	if spec.IsSuperAdmin {
		return nil, errors.New("create the admin first, then promote it")
	}

	db := database.GetDB()
	taken, err := s.usernameTaken(db, spec.Username, 0)
	if err != nil {
		return nil, err
	}
	if taken {
		return nil, ErrAdminUsernameTaken
	}
	hash, err := crypto.HashPasswordAsBcrypt(spec.Password)
	if err != nil {
		return nil, err
	}
	user := &model.User{
		Username:    spec.Username,
		Password:    hash,
		Nickname:    strings.TrimSpace(spec.Nickname),
		Permissions: spec.Permissions,
		Enable:      spec.Enable,
	}
	err = db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(user).Error; err != nil {
			return err
		}
		// Enable has a default of 1, so GORM omits a false zero value on insert.
		// Force the intended value in the same transaction.
		if !spec.Enable {
			return tx.Model(&model.User{}).Where("id = ?", user.Id).Update("enable", false).Error
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	user.Enable = spec.Enable
	if err := s.SetInboundAccess(user.Id, spec.InboundIds); err != nil {
		return nil, err
	}
	return user, nil
}

// UpdateAdmin edits an admin. An empty password keeps the existing one.
func (s *AdminService) UpdateAdmin(id int, spec AdminSpec) error {
	db := database.GetDB()
	var existing model.User
	if err := db.Model(&model.User{}).Where("id = ?", id).First(&existing).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrAdminNotFound
		}
		return err
	}
	if existing.IsReseller {
		return ErrAdminNotFound
	}

	spec.Username = normalizeUsername(spec.Username)
	if spec.Username == "" {
		return errors.New("username is required")
	}
	if len(spec.Username) > MaxUsernameLength {
		return fmt.Errorf("username can not be longer than %d bytes", MaxUsernameLength)
	}
	taken, err := s.usernameTaken(db, spec.Username, id)
	if err != nil {
		return err
	}
	if taken {
		return ErrAdminUsernameTaken
	}

	// Refuse to demote or disable the last super admin: either would leave nobody
	// able to manage admins, with no way back through the UI.
	if existing.IsSuperAdmin && (!spec.IsSuperAdmin || !spec.Enable) {
		last, err := s.isLastSuperAdmin(db, id)
		if err != nil {
			return err
		}
		if last {
			return ErrLastSuperAdmin
		}
	}

	updates := map[string]any{
		"username":       spec.Username,
		"nickname":       strings.TrimSpace(spec.Nickname),
		"permissions":    spec.Permissions,
		"enable":         spec.Enable,
		"is_super_admin": spec.IsSuperAdmin,
	}
	if spec.Password != "" {
		hash, err := crypto.HashPasswordAsBcrypt(spec.Password)
		if err != nil {
			return err
		}
		updates["password"] = hash
		updates["login_epoch"] = gorm.Expr("login_epoch + 1")
	}
	if err := db.Model(&model.User{}).Where("id = ?", id).Updates(updates).Error; err != nil {
		return err
	}
	return s.SetInboundAccess(id, spec.InboundIds)
}

func (s *AdminService) isLastSuperAdmin(db *gorm.DB, exceptId int) (bool, error) {
	var n int64
	if err := db.Model(&model.User{}).
		Where("is_super_admin = ? AND id != ?", true, exceptId).
		Count(&n).Error; err != nil {
		return false, err
	}
	return n == 0, nil
}

// DeleteAdmin removes an admin. The last super admin cannot be deleted.
func (s *AdminService) DeleteAdmin(id int) error {
	db := database.GetDB()
	var user model.User
	if err := db.Model(&model.User{}).Where("id = ?", id).First(&user).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrAdminNotFound
		}
		return err
	}
	if user.IsReseller {
		return ErrAdminNotFound
	}
	if user.IsSuperAdmin {
		last, err := s.isLastSuperAdmin(db, id)
		if err != nil {
			return err
		}
		if last {
			return ErrLastSuperAdmin
		}
	}
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("user_id = ?", id).Delete(&model.InboundAccess{}).Error; err != nil {
			return err
		}
		return tx.Delete(&model.User{}, id).Error
	})
}

// SetInboundAccess replaces the exact set of inbounds an admin may see.
func (s *AdminService) SetInboundAccess(userId int, inboundIds []int) error {
	db := database.GetDB()
	ids := normalizeInboundIds(inboundIds)
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("user_id = ?", userId).Delete(&model.InboundAccess{}).Error; err != nil {
			return err
		}
		if len(ids) == 0 {
			return nil
		}
		// Validate every id so a typo cannot create a dangling grant.
		var count int64
		if err := tx.Model(&model.Inbound{}).Where("id IN ?", ids).Count(&count).Error; err != nil {
			return err
		}
		if int(count) != len(ids) {
			return fmt.Errorf("one or more inbounds do not exist")
		}
		grants := make([]model.InboundAccess, 0, len(ids))
		for _, inboundId := range ids {
			grants = append(grants, model.InboundAccess{UserId: userId, InboundId: inboundId})
		}
		return tx.Create(&grants).Error
	})
}

func normalizeInboundIds(ids []int) []int {
	seen := make(map[int]struct{}, len(ids))
	out := make([]int, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

// InboundIdsFor returns the inbound ids explicitly granted to an admin.
func (s *AdminService) InboundIdsFor(userId int) ([]int, error) {
	db := database.GetDB()
	var ids []int
	if err := db.Model(&model.InboundAccess{}).
		Where("user_id = ?", userId).Order("inbound_id asc").Pluck("inbound_id", &ids).Error; err != nil {
		return nil, err
	}
	if ids == nil {
		ids = []int{}
	}
	return ids, nil
}

// CanAccessInbound reports whether the user may see and act on an inbound.
// Super admins see everything; other admins need an explicit grant.
func (s *AdminService) CanAccessInbound(user *model.User, inboundId int) (bool, error) {
	if user == nil || !user.Enable {
		return false, nil
	}
	if user.IsSuperAdmin {
		return true, nil
	}
	db := database.GetDB()
	var n int64
	if err := db.Model(&model.InboundAccess{}).
		Where("user_id = ? AND inbound_id = ?", user.Id, inboundId).Count(&n).Error; err != nil {
		return false, err
	}
	return n > 0, nil
}
