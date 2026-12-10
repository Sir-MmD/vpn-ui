package panel

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/dbtest"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/util/crypto"
)

func setupAdminDB(t *testing.T) model.User {
	t.Helper()
	dbtest.InitDB(t, filepath.Join(t.TempDir(), "x-ui.db"))
	var user model.User
	if err := database.GetDB().Model(&model.User{}).Order("id asc").First(&user).Error; err != nil {
		t.Fatalf("load seeded admin: %v", err)
	}
	if !user.IsSuperAdmin || !user.Enable {
		t.Fatalf("seeded user is not an enabled super admin: %+v", user)
	}
	return user
}

func TestAdminServiceAddAndGet(t *testing.T) {
	setupAdminDB(t)
	svc := &AdminService{}
	user, err := svc.AddAdmin(AdminSpec{
		Username:    "  Ops ",
		Password:    "hunter2",
		Nickname:    "Ops",
		Permissions: model.PermCreateClient | model.PermAccessInbounds,
		Enable:      true,
		InboundIds:  []int{},
	})
	if err != nil {
		t.Fatalf("AddAdmin: %v", err)
	}
	if user.Username != "ops" {
		t.Fatalf("username = %q, want normalized ops", user.Username)
	}
	if !crypto.CheckPasswordHash(user.Password, "hunter2") {
		t.Fatal("password was not stored as a bcrypt hash")
	}
	view, err := svc.GetAdmin(user.Id)
	if err != nil {
		t.Fatalf("GetAdmin: %v", err)
	}
	if view.Nickname != "Ops" || !view.Enable {
		t.Fatalf("view = %+v", view)
	}
	if len(view.Permissions) != 2 {
		t.Fatalf("permissions = %v, want two slugs", view.Permissions)
	}
}

func TestAdminServiceDisabledAdminStaysDisabled(t *testing.T) {
	setupAdminDB(t)
	svc := &AdminService{}
	user, err := svc.AddAdmin(AdminSpec{
		Username: "disabled",
		Password: "hunter2",
		Enable:   false,
	})
	if err != nil {
		t.Fatalf("AddAdmin: %v", err)
	}
	var stored model.User
	if err := database.GetDB().Model(&model.User{}).Where("id = ?", user.Id).First(&stored).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if stored.Enable {
		t.Fatal("disabled admin was stored enabled; the gorm default trap is back")
	}
	if stored.Can(model.PermCreateClient) {
		t.Fatal("disabled admin passed a permission check")
	}
}

func TestAdminServiceLastSuperAdminGuard(t *testing.T) {
	super := setupAdminDB(t)
	svc := &AdminService{}
	err := svc.UpdateAdmin(super.Id, AdminSpec{
		Username:     super.Username,
		Enable:       true,
		IsSuperAdmin: false,
	})
	if !errors.Is(err, ErrLastSuperAdmin) {
		t.Fatalf("demote last super admin = %v, want ErrLastSuperAdmin", err)
	}
	if err := svc.DeleteAdmin(super.Id); !errors.Is(err, ErrLastSuperAdmin) {
		t.Fatalf("delete last super admin = %v, want ErrLastSuperAdmin", err)
	}

	second, err := svc.AddAdmin(AdminSpec{Username: "second", Password: "hunter2", Enable: true})
	if err != nil {
		t.Fatalf("AddAdmin: %v", err)
	}
	if err := svc.UpdateAdmin(second.Id, AdminSpec{
		Username:     "second",
		Enable:       true,
		IsSuperAdmin: true,
	}); err != nil {
		t.Fatalf("promote second: %v", err)
	}
	if err := svc.UpdateAdmin(super.Id, AdminSpec{
		Username:     super.Username,
		Enable:       true,
		IsSuperAdmin: false,
	}); err != nil {
		t.Fatalf("demote first with another super admin: %v", err)
	}
}

func TestAdminServiceInboundAccess(t *testing.T) {
	setupAdminDB(t)
	db := database.GetDB()
	svc := &AdminService{}
	admin, err := svc.AddAdmin(AdminSpec{Username: "viewer", Password: "hunter2", Enable: true})
	if err != nil {
		t.Fatalf("AddAdmin: %v", err)
	}
	inbounds := []model.Inbound{
		{UserId: admin.Id, Remark: "one", Port: 10001, Protocol: model.VLESS, Tag: "in-10001"},
		{UserId: admin.Id, Remark: "two", Port: 10002, Protocol: model.VLESS, Tag: "in-10002"},
	}
	if err := db.Create(&inbounds).Error; err != nil {
		t.Fatalf("create inbounds: %v", err)
	}
	if err := svc.SetInboundAccess(admin.Id, []int{inbounds[0].Id, inbounds[1].Id, inbounds[0].Id}); err != nil {
		t.Fatalf("SetInboundAccess: %v", err)
	}
	ids, err := svc.InboundIdsFor(admin.Id)
	if err != nil {
		t.Fatalf("InboundIdsFor: %v", err)
	}
	if len(ids) != 2 {
		t.Fatalf("grants = %v, want two unique ids", ids)
	}
	ok, err := svc.CanAccessInbound(admin, inbounds[0].Id)
	if err != nil || !ok {
		t.Fatalf("CanAccessInbound = %v, %v", ok, err)
	}
	if err := svc.SetInboundAccess(admin.Id, []int{}); err != nil {
		t.Fatalf("clear access: %v", err)
	}
	ok, err = svc.CanAccessInbound(admin, inbounds[0].Id)
	if err != nil || ok {
		t.Fatalf("access after clear = %v, %v", ok, err)
	}
	if err := svc.SetInboundAccess(admin.Id, []int{999999}); err == nil {
		t.Fatal("assigning a nonexistent inbound must fail")
	}
}
