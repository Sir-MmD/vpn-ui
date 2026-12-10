package controller

import (
	"net/http"
	"strconv"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/web/middleware"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service/panel"
	"github.com/mhsanaei/3x-ui/v3/internal/web/session"

	"github.com/gin-gonic/gin"
)

// AdminController exposes multi-admin management. Listing and mutating admins
// is super-admin-only; every logged-in admin may read its own profile.
type AdminController struct {
	adminService    panel.AdminService
	resellerService panel.ResellerService
}

func NewAdminController(g *gin.RouterGroup) *AdminController {
	a := &AdminController{}
	a.initRouter(g)
	return a
}

func (a *AdminController) initRouter(g *gin.RouterGroup) {
	g.GET("/current", a.current)
	g.GET("", middleware.RequireSuperAdmin(), a.list)
	g.GET("/get/:id", middleware.RequireSuperAdmin(), a.get)
	g.POST("/add", middleware.RequireSuperAdmin(), a.add)
	g.POST("/update/:id", middleware.RequireSuperAdmin(), a.update)
	g.POST("/del/:id", middleware.RequireSuperAdmin(), a.delete)
	g.POST("/inbounds/:id", middleware.RequireSuperAdmin(), a.setInbounds)
}

type adminSpecBody struct {
	Username     string   `json:"username"`
	Password     string   `json:"password"`
	Nickname     string   `json:"nickname"`
	Permissions  []string `json:"permissions"`
	Enable       bool     `json:"enable"`
	IsSuperAdmin bool     `json:"isSuperAdmin"`
	InboundIds   []int    `json:"inboundIds"`
}

func (b adminSpecBody) spec() panel.AdminSpec {
	return panel.AdminSpec{
		Username:     b.Username,
		Password:     b.Password,
		Nickname:     b.Nickname,
		Permissions:  model.PermissionsFromSlugs(b.Permissions),
		Enable:       b.Enable,
		IsSuperAdmin: b.IsSuperAdmin,
		InboundIds:   b.InboundIds,
	}
}

func (a *AdminController) current(c *gin.Context) {
	user := session.GetLoginUser(c)
	if user == nil {
		pureJsonMsg(c, http.StatusUnauthorized, false, "not logged in")
		return
	}
	view := gin.H{
		"id":              user.Id,
		"username":        user.Username,
		"nickname":        user.Nickname,
		"isSuperAdmin":    user.IsSuperAdmin,
		"isReseller":      user.IsReseller,
		"enable":          user.Enable,
		"twoFactorEnable": user.TwoFactorEnable,
		"permissions":     user.Permissions.Slugs(),
	}
	jsonObj(c, view, nil)
}

func (a *AdminController) list(c *gin.Context) {
	rows, err := a.adminService.GetAdmins()
	jsonObj(c, rows, err)
}

func (a *AdminController) get(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, "invalid id", err)
		return
	}
	view, err := a.adminService.GetAdmin(id)
	jsonObj(c, view, err)
}

func (a *AdminController) add(c *gin.Context) {
	var body adminSpecBody
	if err := c.ShouldBindJSON(&body); err != nil {
		jsonMsg(c, "invalid form data", err)
		return
	}
	user, err := a.adminService.AddAdmin(body.spec())
	if err != nil {
		jsonMsg(c, err.Error(), err)
		return
	}
	jsonObj(c, gin.H{"id": user.Id, "username": user.Username}, nil)
}

func (a *AdminController) update(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, "invalid id", err)
		return
	}
	var body adminSpecBody
	if err := c.ShouldBindJSON(&body); err != nil {
		jsonMsg(c, "invalid form data", err)
		return
	}
	if err := a.adminService.UpdateAdmin(id, body.spec()); err != nil {
		jsonMsg(c, err.Error(), err)
		return
	}
	jsonObj(c, gin.H{"id": id}, nil)
}

func (a *AdminController) delete(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, "invalid id", err)
		return
	}
	if user := session.GetLoginUser(c); user != nil && user.Id == id {
		jsonMsg(c, "you cannot delete your own account", nil)
		return
	}
	if err := a.adminService.DeleteAdmin(id); err != nil {
		jsonMsg(c, err.Error(), err)
		return
	}
	jsonObj(c, gin.H{"id": id}, nil)
}

type inboundAccessBody struct {
	InboundIds []int `json:"inboundIds"`
}

func (a *AdminController) setInbounds(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, "invalid id", err)
		return
	}
	var body inboundAccessBody
	if err := c.ShouldBindJSON(&body); err != nil {
		jsonMsg(c, "invalid form data", err)
		return
	}
	if err := a.adminService.SetInboundAccess(id, body.InboundIds); err != nil {
		jsonMsg(c, err.Error(), err)
		return
	}
	jsonObj(c, gin.H{"id": id}, nil)
}

// ResellerController exposes reseller management to the super admin.
type ResellerController struct {
	resellerService panel.ResellerService
}

func NewResellerController(g *gin.RouterGroup) *ResellerController {
	a := &ResellerController{}
	a.initRouter(g)
	return a
}

func (a *ResellerController) initRouter(g *gin.RouterGroup) {
	g.Use(middleware.RequireSuperAdmin())
	g.GET("", a.list)
	g.GET("/get/:id", a.get)
	g.POST("/add", a.add)
	g.POST("/update/:id", a.update)
	g.POST("/del/:id", a.delete)
	g.POST("/allowance/:id", a.setAllowance)
}

type resellerSpecBody struct {
	Username            string `json:"username"`
	Password            string `json:"password"`
	Nickname            string `json:"nickname"`
	Enable              bool   `json:"enable"`
	AllowanceBytes      int64  `json:"allowanceBytes"`
	Unlimited           bool   `json:"unlimited"`
	DaysPerGB           int    `json:"daysPerGb"`
	MinCreateGB         int    `json:"minCreateGb"`
	MinAddGB            int    `json:"minAddGb"`
	AllowExternalProxy  bool   `json:"allowExternalProxy"`
	AllowOverview       bool   `json:"allowOverview"`
	AllowOverviewManage bool   `json:"allowOverviewManage"`
}

func (b resellerSpecBody) spec(createdBy int) panel.ResellerSpec {
	return panel.ResellerSpec{
		Username:            b.Username,
		Password:            b.Password,
		Nickname:            b.Nickname,
		Enable:              b.Enable,
		AllowanceBytes:      b.AllowanceBytes,
		Unlimited:           b.Unlimited,
		DaysPerGB:           b.DaysPerGB,
		MinCreateGB:         b.MinCreateGB,
		MinAddGB:            b.MinAddGB,
		AllowExternalProxy:  b.AllowExternalProxy,
		AllowOverview:       b.AllowOverview,
		AllowOverviewManage: b.AllowOverviewManage,
		CreatedBy:           createdBy,
	}
}

func (a *ResellerController) list(c *gin.Context) {
	rows, err := a.resellerService.GetResellers()
	jsonObj(c, rows, err)
}

func (a *ResellerController) get(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, "invalid id", err)
		return
	}
	view, err := a.resellerService.GetReseller(id)
	jsonObj(c, view, err)
}

func (a *ResellerController) add(c *gin.Context) {
	var body resellerSpecBody
	if err := c.ShouldBindJSON(&body); err != nil {
		jsonMsg(c, "invalid form data", err)
		return
	}
	createdBy := 0
	if user := session.GetLoginUser(c); user != nil {
		createdBy = user.Id
	}
	user, err := a.resellerService.AddReseller(body.spec(createdBy))
	if err != nil {
		jsonMsg(c, err.Error(), err)
		return
	}
	jsonObj(c, gin.H{"userId": user.Id, "username": user.Username}, nil)
}

func (a *ResellerController) update(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, "invalid id", err)
		return
	}
	var body resellerSpecBody
	if err := c.ShouldBindJSON(&body); err != nil {
		jsonMsg(c, "invalid form data", err)
		return
	}
	if err := a.resellerService.UpdateReseller(id, body.spec(0)); err != nil {
		jsonMsg(c, err.Error(), err)
		return
	}
	jsonObj(c, gin.H{"userId": id}, nil)
}

func (a *ResellerController) delete(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, "invalid id", err)
		return
	}
	if err := a.resellerService.DeleteReseller(id); err != nil {
		jsonMsg(c, err.Error(), err)
		return
	}
	jsonObj(c, gin.H{"userId": id}, nil)
}

type allowanceBody struct {
	AllowanceBytes int64 `json:"allowanceBytes"`
	Unlimited      bool  `json:"unlimited"`
}

func (a *ResellerController) setAllowance(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, "invalid id", err)
		return
	}
	var body allowanceBody
	if err := c.ShouldBindJSON(&body); err != nil {
		jsonMsg(c, "invalid form data", err)
		return
	}
	if err := a.resellerService.SetAllowance(id, body.AllowanceBytes, body.Unlimited); err != nil {
		jsonMsg(c, err.Error(), err)
		return
	}
	jsonObj(c, gin.H{"userId": id}, nil)
}
