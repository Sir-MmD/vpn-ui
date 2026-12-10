package panel

import (
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/util/common"
	"github.com/mhsanaei/3x-ui/v3/internal/util/crypto"

	"gorm.io/gorm"
)

// ResellerService owns the balance an admin grants a reseller, the accounts the
// reseller sells, and the arithmetic that moves bytes between the two.
type ResellerService struct{}

const oneGB = int64(1024 * 1024 * 1024)

var (
	ErrNotAReseller        = errors.New("that account is not a reseller")
	ErrResellerNotFound    = errors.New("reseller not found")
	ErrResellerNameTaken   = errors.New("that username is already taken")
	ErrInsufficientBalance = errors.New("not enough traffic left on your balance")
	ErrBelowMinCreate      = errors.New("below the minimum traffic you may create an account with")
	ErrBelowMinAdd         = errors.New("below the minimum traffic you may add in one edit")
	ErrUnlimitedAccount    = errors.New("you cannot create an account with unlimited traffic")
	ErrInvalidQuota        = errors.New("that traffic quota is not a number of bytes an account can hold")
	ErrResellerHasClients  = errors.New("this reseller still owns accounts; delete them first")
)

func gbToBytes(gb int) int64 {
	if gb <= 0 {
		return 0
	}
	if int64(gb) > math.MaxInt64/oneGB {
		return math.MaxInt64
	}
	return int64(gb) * oneGB
}

// AvailableBytes is what a reseller may still commit. It is zero for an
// unlimited reseller, so callers must test Unlimited before reading it.
func AvailableBytes(p model.ResellerProfile) int64 {
	if p.Unlimited {
		return 0
	}
	spent := p.SpentBytes
	if spent < 0 {
		spent = 0
	}
	available := p.AllowanceBytes - spent
	if available < 0 {
		return 0
	}
	return available
}

func shortBy(want, available int64) error {
	short := want - available
	if short < 0 {
		short = 0
	}
	return fmt.Errorf("%w: you are short %s", ErrInsufficientBalance, common.FormatTraffic(short))
}

// QuoteInput is everything one client mutation needs to be priced.
type QuoteInput struct {
	Profile       model.ResellerProfile
	Create        bool
	OldTotal      int64
	NewTotal      int64
	OldCharged    int64
	Consumed      int64
	CurrentExpiry int64
	NowMillis     int64
	Reset         bool
	ClearedBytes  int64
}

// ChargeQuote is the decided effect of one mutation, computed before any write.
type ChargeQuote struct {
	DeltaSpent  int64
	NewCharged  int64
	ForceExpiry bool
	ExpiryTime  int64
}

// Quote prices one client mutation against a reseller's limits. Bytes already
// consumed are never refundable.
func Quote(in QuoteInput) (ChargeQuote, error) {
	p := in.Profile
	available := AvailableBytes(p)

	if in.Reset {
		cleared := in.ClearedBytes
		if cleared < 0 {
			cleared = 0
		}
		if !p.Unlimited && cleared > available {
			return ChargeQuote{}, shortBy(cleared, available)
		}
		q := ChargeQuote{DeltaSpent: cleared, NewCharged: in.OldCharged + cleared}
		q.ForceExpiry, q.ExpiryTime = forcedExpiry(p, in, q.DeltaSpent)
		return q, nil
	}

	if in.NewTotal < 0 {
		return ChargeQuote{}, ErrInvalidQuota
	}
	if in.NewTotal == 0 && (!p.Unlimited || in.OldCharged > 0) {
		return ChargeQuote{}, ErrUnlimitedAccount
	}

	var q ChargeQuote
	switch {
	case in.Create:
		if min := gbToBytes(p.MinCreateGB); min > 0 && in.NewTotal < min {
			return ChargeQuote{}, fmt.Errorf("%w: %d GB", ErrBelowMinCreate, p.MinCreateGB)
		}
		if !p.Unlimited && in.NewTotal > available {
			return ChargeQuote{}, shortBy(in.NewTotal, available)
		}
		q.DeltaSpent = in.NewTotal
		q.NewCharged = in.NewTotal

	case in.NewTotal > in.OldTotal:
		delta := in.NewTotal - in.OldTotal
		if min := gbToBytes(p.MinAddGB); min > 0 && delta < min {
			return ChargeQuote{}, fmt.Errorf("%w: %d GB", ErrBelowMinAdd, p.MinAddGB)
		}
		if !p.Unlimited && delta > available {
			return ChargeQuote{}, shortBy(delta, available)
		}
		q.DeltaSpent = delta
		q.NewCharged = in.OldCharged + delta

	case in.NewTotal < in.OldTotal:
		newCharged := in.NewTotal
		if in.Consumed > newCharged {
			newCharged = in.Consumed
		}
		if newCharged > in.OldCharged {
			newCharged = in.OldCharged
		}
		q.DeltaSpent = newCharged - in.OldCharged
		q.NewCharged = newCharged

	default:
		q.NewCharged = in.OldCharged
	}

	q.ForceExpiry, q.ExpiryTime = forcedExpiry(p, in, q.DeltaSpent)
	return q, nil
}

func forcedExpiry(p model.ResellerProfile, in QuoteInput, deltaSpent int64) (bool, int64) {
	if p.DaysPerGB <= 0 || deltaSpent == 0 || in.NewTotal <= 0 {
		return false, 0
	}
	base := in.CurrentExpiry
	if base < in.NowMillis {
		base = in.NowMillis
	}
	days := float64(deltaSpent) / float64(oneGB) * float64(p.DaysPerGB)
	ms := days * 24 * 60 * 60 * 1000
	const maxOffsetMs = int64(100*365*24) * 60 * 60 * 1000
	var out int64
	switch {
	case ms > float64(maxOffsetMs):
		out = base + maxOffsetMs
	case ms < float64(-maxOffsetMs):
		out = base - maxOffsetMs
	default:
		out = base + int64(ms)
	}
	if out < in.NowMillis {
		out = in.NowMillis
	}
	return true, out
}

// ResellerView is a reseller as shown to the UI.
type ResellerView struct {
	Id                  int    `json:"id"`
	UserId              int    `json:"userId"`
	Username            string `json:"username"`
	Nickname            string `json:"nickname"`
	Enable              bool   `json:"enable"`
	AllowanceBytes      int64  `json:"allowanceBytes"`
	SpentBytes          int64  `json:"spentBytes"`
	AvailableBytes      int64  `json:"availableBytes"`
	Unlimited           bool   `json:"unlimited"`
	DaysPerGB           int    `json:"daysPerGb"`
	MinCreateGB         int    `json:"minCreateGb"`
	MinAddGB            int    `json:"minAddGb"`
	AllowExternalProxy  bool   `json:"allowExternalProxy"`
	AllowOverview       bool   `json:"allowOverview"`
	AllowOverviewManage bool   `json:"allowOverviewManage"`
	CreatedBy           int    `json:"createdBy"`
	ClientCount         int64  `json:"clientCount"`
}

// ResellerSpec is the mutable shape submitted by the Resellers page.
type ResellerSpec struct {
	Username            string
	Password            string
	Nickname            string
	Enable              bool
	AllowanceBytes      int64
	Unlimited           bool
	DaysPerGB           int
	MinCreateGB         int
	MinAddGB            int
	AllowExternalProxy  bool
	AllowOverview       bool
	AllowOverviewManage bool
	CreatedBy           int
}

func (s *ResellerService) view(p *model.ResellerProfile, u *model.User, clientCount int64) ResellerView {
	return ResellerView{
		Id:                  p.Id,
		UserId:              p.UserId,
		Username:            u.Username,
		Nickname:            u.Nickname,
		Enable:              u.Enable,
		AllowanceBytes:      p.AllowanceBytes,
		SpentBytes:          p.SpentBytes,
		AvailableBytes:      AvailableBytes(*p),
		Unlimited:           p.Unlimited,
		DaysPerGB:           p.DaysPerGB,
		MinCreateGB:         p.MinCreateGB,
		MinAddGB:            p.MinAddGB,
		AllowExternalProxy:  p.AllowExternalProxy,
		AllowOverview:       p.AllowOverview,
		AllowOverviewManage: p.AllowOverviewManage,
		CreatedBy:           p.CreatedBy,
		ClientCount:         clientCount,
	}
}

// GetResellers lists every reseller with its balance and owned-account count.
func (s *ResellerService) GetResellers() ([]ResellerView, error) {
	db := database.GetDB()
	var users []model.User
	if err := db.Model(&model.User{}).Where("is_reseller = ?", true).Order("id asc").Find(&users).Error; err != nil {
		return nil, err
	}
	out := make([]ResellerView, 0, len(users))
	for i := range users {
		var profile model.ResellerProfile
		if err := db.Model(&model.ResellerProfile{}).Where("user_id = ?", users[i].Id).First(&profile).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				continue
			}
			return nil, err
		}
		var count int64
		if err := db.Model(&model.ResellerClient{}).Where("user_id = ?", users[i].Id).Count(&count).Error; err != nil {
			return nil, err
		}
		out = append(out, s.view(&profile, &users[i], count))
	}
	return out, nil
}

// GetReseller returns one reseller by user id.
func (s *ResellerService) GetReseller(userId int) (*ResellerView, error) {
	db := database.GetDB()
	var user model.User
	if err := db.Model(&model.User{}).Where("id = ? AND is_reseller = ?", userId, true).First(&user).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrResellerNotFound
		}
		return nil, err
	}
	var profile model.ResellerProfile
	if err := db.Model(&model.ResellerProfile{}).Where("user_id = ?", userId).First(&profile).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotAReseller
		}
		return nil, err
	}
	var count int64
	if err := db.Model(&model.ResellerClient{}).Where("user_id = ?", userId).Count(&count).Error; err != nil {
		return nil, err
	}
	view := s.view(&profile, &user, count)
	return &view, nil
}

// ProfileFor loads a reseller's profile. ErrNotAReseller is returned for an
// account that is not a reseller, so a caller cannot price an admin's action.
func (s *ResellerService) ProfileFor(userId int) (*model.ResellerProfile, error) {
	p := &model.ResellerProfile{}
	err := database.GetDB().Model(&model.ResellerProfile{}).
		Where("user_id = ?", userId).First(p).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotAReseller
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

// AddReseller creates the user row and the profile in one transaction.
func (s *ResellerService) AddReseller(spec ResellerSpec) (*model.User, error) {
	username := normalizeUsername(spec.Username)
	if username == "" {
		return nil, errors.New("username is required")
	}
	if len(username) > MaxUsernameLength {
		return nil, fmt.Errorf("username can not be longer than %d bytes", MaxUsernameLength)
	}
	if spec.Password == "" {
		return nil, errors.New("password is required")
	}
	if spec.AllowanceBytes < 0 {
		return nil, errors.New("allowance cannot be negative")
	}
	db := database.GetDB()
	taken, err := (&AdminService{}).usernameTaken(db, username, 0)
	if err != nil {
		return nil, err
	}
	if taken {
		return nil, ErrResellerNameTaken
	}
	hash, err := crypto.HashPasswordAsBcrypt(spec.Password)
	if err != nil {
		return nil, err
	}
	user := &model.User{
		Username:   username,
		Password:   hash,
		Nickname:   strings.TrimSpace(spec.Nickname),
		IsReseller: true,
		Enable:     spec.Enable,
	}
	profile := &model.ResellerProfile{
		UserId:              user.Id,
		AllowanceBytes:      spec.AllowanceBytes,
		Unlimited:           spec.Unlimited,
		DaysPerGB:           spec.DaysPerGB,
		MinCreateGB:         spec.MinCreateGB,
		MinAddGB:            spec.MinAddGB,
		AllowExternalProxy:  spec.AllowExternalProxy,
		AllowOverview:       spec.AllowOverview,
		AllowOverviewManage: spec.AllowOverviewManage,
		CreatedBy:           spec.CreatedBy,
	}
	err = db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(user).Error; err != nil {
			return err
		}
		if !spec.Enable {
			if err := tx.Model(&model.User{}).Where("id = ?", user.Id).Update("enable", false).Error; err != nil {
				return err
			}
		}
		profile.UserId = user.Id
		return tx.Create(profile).Error
	})
	if err != nil {
		return nil, err
	}
	user.Enable = spec.Enable
	return user, nil
}

// UpdateReseller edits the user and profile. An empty password is unchanged.
func (s *ResellerService) UpdateReseller(userId int, spec ResellerSpec) error {
	db := database.GetDB()
	var user model.User
	if err := db.Model(&model.User{}).Where("id = ? AND is_reseller = ?", userId, true).First(&user).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrResellerNotFound
		}
		return err
	}
	username := normalizeUsername(spec.Username)
	if username == "" {
		return errors.New("username is required")
	}
	taken, err := (&AdminService{}).usernameTaken(db, username, userId)
	if err != nil {
		return err
	}
	if taken {
		return ErrResellerNameTaken
	}
	if spec.AllowanceBytes < 0 {
		return errors.New("allowance cannot be negative")
	}
	updates := map[string]any{
		"username": username,
		"nickname": strings.TrimSpace(spec.Nickname),
		"enable":   spec.Enable,
	}
	if spec.Password != "" {
		hash, err := crypto.HashPasswordAsBcrypt(spec.Password)
		if err != nil {
			return err
		}
		updates["password"] = hash
		updates["login_epoch"] = gorm.Expr("login_epoch + 1")
	}
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&model.User{}).Where("id = ?", userId).Updates(updates).Error; err != nil {
			return err
		}
		return tx.Model(&model.ResellerProfile{}).Where("user_id = ?", userId).Updates(map[string]any{
			"allowance_bytes":       spec.AllowanceBytes,
			"unlimited":             spec.Unlimited,
			"days_per_gb":           spec.DaysPerGB,
			"min_create_gb":         spec.MinCreateGB,
			"min_add_gb":            spec.MinAddGB,
			"allow_external_proxy":  spec.AllowExternalProxy,
			"allow_overview":        spec.AllowOverview,
			"allow_overview_manage": spec.AllowOverviewManage,
		}).Error
	})
}

// DeleteReseller removes a reseller only when it owns no accounts.
func (s *ResellerService) DeleteReseller(userId int) error {
	db := database.GetDB()
	var user model.User
	if err := db.Model(&model.User{}).Where("id = ? AND is_reseller = ?", userId, true).First(&user).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrResellerNotFound
		}
		return err
	}
	var clients int64
	if err := db.Model(&model.ResellerClient{}).Where("user_id = ?", userId).Count(&clients).Error; err != nil {
		return err
	}
	if clients > 0 {
		return ErrResellerHasClients
	}
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("user_id = ?", userId).Delete(&model.ResellerProfile{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_id = ?", userId).Delete(&model.InboundAccess{}).Error; err != nil {
			return err
		}
		return tx.Delete(&model.User{}, userId).Error
	})
}

// SetAllowance changes a reseller's balance without touching its profile levers.
func (s *ResellerService) SetAllowance(userId int, allowanceBytes int64, unlimited bool) error {
	if allowanceBytes < 0 {
		return errors.New("allowance cannot be negative")
	}
	res := database.GetDB().Model(&model.ResellerProfile{}).Where("user_id = ?", userId).
		Updates(map[string]any{"allowance_bytes": allowanceBytes, "unlimited": unlimited})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotAReseller
	}
	return nil
}

// ReserveAdd commits additional bytes to an account and charges the balance.
// It is the write side of Quote: callers price first, then call this.
func (s *ResellerService) ReserveAdd(userId int, email string, inboundId int, addBytes, allTimeBase int64) error {
	if addBytes < 0 {
		return ErrInvalidQuota
	}
	return database.GetDB().Transaction(func(tx *gorm.DB) error {
		var profile model.ResellerProfile
		if err := tx.Model(&model.ResellerProfile{}).Where("user_id = ?", userId).First(&profile).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrNotAReseller
			}
			return err
		}
		if !profile.Unlimited && addBytes > AvailableBytes(profile) {
			return shortBy(addBytes, AvailableBytes(profile))
		}
		if err := tx.Model(&model.ResellerProfile{}).Where("id = ?", profile.Id).
			Update("spent_bytes", gorm.Expr("spent_bytes + ?", addBytes)).Error; err != nil {
			return err
		}
		var owned model.ResellerClient
		err := tx.Model(&model.ResellerClient{}).Where("email = ?", email).First(&owned).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return tx.Create(&model.ResellerClient{
				Email: email, InboundId: inboundId, UserId: userId,
				ChargedBytes: addBytes, AllTimeBase: allTimeBase,
			}).Error
		}
		if err != nil {
			return err
		}
		if owned.UserId != userId {
			return errors.New("that account belongs to another reseller")
		}
		return tx.Model(&model.ResellerClient{}).Where("id = ?", owned.Id).Updates(map[string]any{
			"charged_bytes": gorm.Expr("charged_bytes + ?", addBytes),
			"all_time_base": allTimeBase,
		}).Error
	})
}

// Release deletes the ownership row and refunds the unused charge.
func (s *ResellerService) Release(email string, refundBytes int64) error {
	if refundBytes < 0 {
		refundBytes = 0
	}
	return database.GetDB().Transaction(func(tx *gorm.DB) error {
		var owned model.ResellerClient
		if err := tx.Model(&model.ResellerClient{}).Where("email = ?", email).First(&owned).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			}
			return err
		}
		if refundBytes > owned.ChargedBytes {
			refundBytes = owned.ChargedBytes
		}
		if err := tx.Model(&model.ResellerProfile{}).Where("user_id = ?", owned.UserId).
			Update("spent_bytes", gorm.Expr("spent_bytes - ?", refundBytes)).Error; err != nil {
			return err
		}
		return tx.Delete(&model.ResellerClient{}, owned.Id).Error
	})
}

// OwnedEmails returns the accounts a reseller created.
func (s *ResellerService) OwnedEmails(userId int) (map[string]bool, error) {
	var emails []string
	if err := database.GetDB().Model(&model.ResellerClient{}).
		Where("user_id = ?", userId).Pluck("email", &emails).Error; err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(emails))
	for _, e := range emails {
		out[strings.ToLower(e)] = true
	}
	return out, nil
}
