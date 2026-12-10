package model

// Permission is a bitmask of what a panel admin may do. It is stored as an
// integer column on User. A super admin bypasses the mask entirely and is the
// only role that may manage other admins.
//
// Bits are positional storage. Slugs are the stable wire/UI representation, so
// existing bits must never be reordered or renumbered; append new bits.
type Permission int64

const (
	PermAccessInbounds Permission = 1 << iota
	PermCreateInbound
	PermEditInbound
	PermDeleteInbound
	PermCreateClient
	PermEditClient
	PermDeleteClient
	PermBulkOperation
	PermCoreSettings
	PermXraySettings
	PermPanelSettings
	PermManageResellers
	PermOverviewManage
	PermAccessOverview
)

// resellerPerms is what a reseller may do. The role derives its mask instead of
// trusting the stored column, so a stale or tampered permissions value cannot
// widen it.
const resellerPerms = PermAccessInbounds | PermCreateClient | PermEditClient |
	PermDeleteClient | PermBulkOperation

// PermissionDef pairs a permission bit with its stable wire slug.
type PermissionDef struct {
	Bit  Permission `json:"-"`
	Slug string     `json:"slug"`
}

// AllPermissions is the canonical list, in UI render order.
var AllPermissions = []PermissionDef{
	{PermAccessInbounds, "accessInbounds"},
	{PermCreateInbound, "createInbound"},
	{PermEditInbound, "editInbound"},
	{PermDeleteInbound, "deleteInbound"},
	{PermCreateClient, "createClient"},
	{PermEditClient, "editClient"},
	{PermDeleteClient, "deleteClient"},
	{PermBulkOperation, "bulkOperation"},
	{PermCoreSettings, "accessCoreSettings"},
	{PermXraySettings, "accessXraySettings"},
	{PermPanelSettings, "accessPanelSettings"},
	{PermManageResellers, "manageResellers"},
	{PermAccessOverview, "accessOverview"},
	{PermOverviewManage, "manageOverview"},
}

// Has reports whether every bit in q is set in p.
func (p Permission) Has(q Permission) bool { return p&q == q }

// Slugs expands the mask into its wire slugs.
func (p Permission) Slugs() []string {
	out := make([]string, 0, len(AllPermissions))
	for _, d := range AllPermissions {
		if p.Has(d.Bit) {
			out = append(out, d.Slug)
		}
	}
	return out
}

// PermissionsFromSlugs folds wire slugs back into a mask. Unknown slugs are
// ignored so an outdated client cannot fail a whole save.
func PermissionsFromSlugs(slugs []string) Permission {
	var p Permission
	for _, s := range slugs {
		for _, d := range AllPermissions {
			if d.Slug == s {
				p |= d.Bit
				break
			}
		}
	}
	return p
}

// Can reports whether the user may perform perm. A disabled user can do
// nothing; a super admin can do everything; a reseller is constrained by the
// derived reseller mask.
func (u *User) Can(perm Permission) bool {
	if u == nil || !u.Enable {
		return false
	}
	if u.IsSuperAdmin {
		return true
	}
	if u.IsReseller {
		return resellerPerms.Has(perm)
	}
	return u.Permissions.Has(perm)
}

// IsAdmin reports whether the user may administer the panel (as opposed to a
// reseller, which only sells accounts).
func (u *User) IsAdmin() bool { return u != nil && !u.IsReseller }
