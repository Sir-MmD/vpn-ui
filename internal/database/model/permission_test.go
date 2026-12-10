package model

import (
	"reflect"
	"testing"
)

func TestPermissionSlugRoundTrip(t *testing.T) {
	mask := PermAccessInbounds | PermCreateClient | PermAccessOverview
	slugs := mask.Slugs()
	if !reflect.DeepEqual(slugs, []string{"accessInbounds", "createClient", "accessOverview"}) {
		t.Fatalf("Slugs() = %v", slugs)
	}
	if got := PermissionsFromSlugs(slugs); got != mask {
		t.Fatalf("round trip = %d, want %d", got, mask)
	}
	if got := PermissionsFromSlugs([]string{"createClient", "notARealPermission"}); got != PermCreateClient {
		t.Fatalf("unknown slug should be ignored, got %d", got)
	}
}

func TestUserCan(t *testing.T) {
	admin := &User{Enable: true, Permissions: PermCreateClient}
	if !admin.Can(PermCreateClient) {
		t.Fatal("admin with createClient cannot create a client")
	}
	if admin.Can(PermDeleteClient) {
		t.Fatal("admin without deleteClient can delete a client")
	}
	if (&User{Enable: false, IsSuperAdmin: true}).Can(PermPanelSettings) {
		t.Fatal("a disabled super admin must not pass a permission check")
	}
	if !(&User{Enable: true, IsSuperAdmin: true}).Can(PermPanelSettings) {
		t.Fatal("a super admin must pass every permission check")
	}
	reseller := &User{Enable: true, IsReseller: true, Permissions: PermPanelSettings}
	if reseller.Can(PermPanelSettings) {
		t.Fatal("a reseller must not inherit a stale stored permission")
	}
	if !reseller.Can(PermCreateClient) {
		t.Fatal("a reseller must be able to create clients")
	}
	if reseller.Can(PermCreateInbound) {
		t.Fatal("a reseller must not create inbounds")
	}
}
