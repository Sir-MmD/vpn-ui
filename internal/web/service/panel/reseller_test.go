package panel

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/dbtest"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func setupResellerDB(t *testing.T) {
	t.Helper()
	dbtest.InitDB(t, filepath.Join(t.TempDir(), "x-ui.db"))
}

func TestResellerQuoteCreate(t *testing.T) {
	profile := model.ResellerProfile{AllowanceBytes: 10 * oneGB}
	q, err := Quote(QuoteInput{Profile: profile, Create: true, NewTotal: 5 * oneGB, NowMillis: 1})
	if err != nil {
		t.Fatalf("Quote: %v", err)
	}
	if q.DeltaSpent != 5*oneGB || q.NewCharged != 5*oneGB {
		t.Fatalf("quote = %+v", q)
	}
	if _, err := Quote(QuoteInput{Profile: profile, Create: true, NewTotal: 11 * oneGB}); !errors.Is(err, ErrInsufficientBalance) {
		t.Fatalf("over-balance quote = %v, want ErrInsufficientBalance", err)
	}
	if _, err := Quote(QuoteInput{Profile: profile, Create: true, NewTotal: 0}); !errors.Is(err, ErrUnlimitedAccount) {
		t.Fatalf("unlimited account quote = %v, want ErrUnlimitedAccount", err)
	}
	profile.MinCreateGB = 2
	if _, err := Quote(QuoteInput{Profile: profile, Create: true, NewTotal: oneGB}); !errors.Is(err, ErrBelowMinCreate) {
		t.Fatalf("below-minimum quote = %v, want ErrBelowMinCreate", err)
	}
}

func TestResellerQuoteDeductRefundsOnlyUnused(t *testing.T) {
	profile := model.ResellerProfile{AllowanceBytes: 10 * oneGB}
	q, err := Quote(QuoteInput{
		Profile:    profile,
		OldTotal:   10 * oneGB,
		NewTotal:   8 * oneGB,
		OldCharged: 10 * oneGB,
		Consumed:   6 * oneGB,
	})
	if err != nil {
		t.Fatalf("Quote: %v", err)
	}
	if q.NewCharged != 8*oneGB {
		t.Fatalf("NewCharged = %d, want 8GB", q.NewCharged)
	}
	if q.DeltaSpent != -2*oneGB {
		t.Fatalf("DeltaSpent = %d, want -2GB", q.DeltaSpent)
	}
	// Consumption above the new quota keeps the charge at consumption, never
	// above what was originally charged.
	q, err = Quote(QuoteInput{
		Profile:    profile,
		OldTotal:   10 * oneGB,
		NewTotal:   4 * oneGB,
		OldCharged: 10 * oneGB,
		Consumed:   9 * oneGB,
	})
	if err != nil {
		t.Fatalf("Quote: %v", err)
	}
	if q.NewCharged != 9*oneGB || q.DeltaSpent != -oneGB {
		t.Fatalf("quote = %+v, want charge 9GB and refund 1GB", q)
	}
}

func TestResellerLedgerAndCRUD(t *testing.T) {
	setupResellerDB(t)
	svc := &ResellerService{}
	user, err := svc.AddReseller(ResellerSpec{
		Username:       "Reseller",
		Password:       "hunter2",
		Nickname:       "Resell",
		Enable:         true,
		AllowanceBytes: 10 * oneGB,
	})
	if err != nil {
		t.Fatalf("AddReseller: %v", err)
	}
	view, err := svc.GetReseller(user.Id)
	if err != nil {
		t.Fatalf("GetReseller: %v", err)
	}
	if view.Username != "reseller" || view.AvailableBytes != 10*oneGB {
		t.Fatalf("view = %+v", view)
	}

	if err := svc.ReserveAdd(user.Id, "customer@example.com", 1, 5*oneGB, 100); err != nil {
		t.Fatalf("ReserveAdd: %v", err)
	}
	profile, err := svc.ProfileFor(user.Id)
	if err != nil {
		t.Fatalf("ProfileFor: %v", err)
	}
	if profile.SpentBytes != 5*oneGB {
		t.Fatalf("SpentBytes = %d, want 5GB", profile.SpentBytes)
	}
	var owned model.ResellerClient
	if err := database.GetDB().Model(&model.ResellerClient{}).Where("email = ?", "customer@example.com").First(&owned).Error; err != nil {
		t.Fatalf("load ownership: %v", err)
	}
	if owned.ChargedBytes != 5*oneGB || owned.UserId != user.Id {
		t.Fatalf("ownership = %+v", owned)
	}
	if err := svc.ReserveAdd(user.Id, "customer@example.com", 1, 6*oneGB, 200); !errors.Is(err, ErrInsufficientBalance) {
		t.Fatalf("over-reserve = %v, want ErrInsufficientBalance", err)
	}
	if err := svc.DeleteReseller(user.Id); !errors.Is(err, ErrResellerHasClients) {
		t.Fatalf("delete with client = %v, want ErrResellerHasClients", err)
	}
	if err := svc.Release("customer@example.com", 5*oneGB); err != nil {
		t.Fatalf("Release: %v", err)
	}
	profile, err = svc.ProfileFor(user.Id)
	if err != nil {
		t.Fatalf("ProfileFor: %v", err)
	}
	if profile.SpentBytes != 0 {
		t.Fatalf("SpentBytes after release = %d, want 0", profile.SpentBytes)
	}
	if err := svc.SetAllowance(user.Id, 20*oneGB, false); err != nil {
		t.Fatalf("SetAllowance: %v", err)
	}
	if err := svc.DeleteReseller(user.Id); err != nil {
		t.Fatalf("DeleteReseller: %v", err)
	}
	if _, err := svc.GetReseller(user.Id); !errors.Is(err, ErrResellerNotFound) {
		t.Fatalf("GetReseller after delete = %v, want ErrResellerNotFound", err)
	}
}

func TestResellerDisabledStaysDisabled(t *testing.T) {
	setupResellerDB(t)
	svc := &ResellerService{}
	user, err := svc.AddReseller(ResellerSpec{
		Username: "disabled", Password: "hunter2", Enable: false,
		AllowanceBytes: oneGB,
	})
	if err != nil {
		t.Fatalf("AddReseller: %v", err)
	}
	var stored model.User
	if err := database.GetDB().Model(&model.User{}).Where("id = ?", user.Id).First(&stored).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if stored.Enable {
		t.Fatal("disabled reseller was stored enabled")
	}
}
