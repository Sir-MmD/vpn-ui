package model

// InboundAccess grants one admin access to one inbound.
//
// Access is assigned, not inferred from who created the row. A super admin
// ticks which inbounds each admin can see; anything unticked does not exist for
// that admin. Inbound.UserId still records the creator for bookkeeping.
type InboundAccess struct {
	Id        int `json:"id" gorm:"primaryKey;autoIncrement"`
	UserId    int `json:"userId" gorm:"index:idx_inbound_access_user_inbound,unique,priority:1;index"`
	InboundId int `json:"inboundId" gorm:"index:idx_inbound_access_user_inbound,unique,priority:2;index"`
}

func (InboundAccess) TableName() string { return "inbound_accesses" }

// ResellerProfile holds one reseller's balance and the levers an admin sets on
// them. It is split from User because these fields are meaningless for every
// other admin and because SpentBytes is written on every account mutation while
// the User row is read on every request.
type ResellerProfile struct {
	Id     int `json:"id" gorm:"primaryKey;autoIncrement"`
	UserId int `json:"userId" gorm:"uniqueIndex"`

	// AllowanceBytes is the cumulative traffic an admin has granted.
	// SpentBytes is what is committed to live accounts. Available is the
	// difference, clamped at zero.
	AllowanceBytes int64 `json:"allowanceBytes" gorm:"default:0"`
	SpentBytes     int64 `json:"spentBytes" gorm:"default:0"`
	Unlimited      bool  `json:"unlimited" gorm:"default:0"`

	// DaysPerGB > 0 forces an account's duration: expiry is GB * DaysPerGB.
	DaysPerGB   int `json:"daysPerGb" gorm:"default:0"`
	MinCreateGB int `json:"minCreateGb" gorm:"default:0"`
	MinAddGB    int `json:"minAddGb" gorm:"default:0"`

	AllowExternalProxy  bool `json:"allowExternalProxy" gorm:"default:0"`
	AllowOverview       bool `json:"allowOverview" gorm:"default:0"`
	AllowOverviewManage bool `json:"allowOverviewManage" gorm:"default:0"`

	// CreatedBy is the admin who owns this reseller. A non-super admin holding
	// PermManageResellers sees and edits only their own.
	CreatedBy int `json:"createdBy" gorm:"index"`
}

func (ResellerProfile) TableName() string { return "reseller_profiles" }

// ResellerClient records that a reseller owns an account and what it currently
// costs them. Absence of a row means the house owns the account.
type ResellerClient struct {
	Id int `json:"id" gorm:"primaryKey;autoIncrement"`
	// Email is the panel-wide account identity (ClientRecord.Email).
	Email string `json:"email" gorm:"uniqueIndex"`
	// InboundId is the HOME inbound: display only. Memberships are the truth.
	InboundId int `json:"inboundId" gorm:"index"`
	UserId    int `json:"userId" gorm:"index"`
	// ChargedBytes is what the account currently holds against the balance.
	ChargedBytes int64 `json:"chargedBytes" gorm:"default:0"`
	// AllTimeBase is ClientTraffic.AllTime at charge time, so consumption is
	// measured from the charge rather than the account's whole life.
	AllTimeBase int64 `json:"allTimeBase" gorm:"default:0"`
}

func (ResellerClient) TableName() string { return "reseller_clients" }
