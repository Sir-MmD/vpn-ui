package controller

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/mhsanaei/3x-ui/v3/internal/ssl"
)

type sslProfileForm struct {
	Profile string `json:"profile" form:"profile"`
}

type sslUseForm struct {
	Profile string `json:"profile" form:"profile"`
	Target  string `json:"target" form:"target"`
}

type sslNicknameForm struct {
	Profile  string `json:"profile" form:"profile"`
	Nickname string `json:"nickname" form:"nickname"`
}

type sslAutoRenewForm struct {
	Profile string `json:"profile" form:"profile"`
	Enabled bool   `json:"enabled" form:"enabled"`
}

type sslRollbackForm struct {
	Profile string `json:"profile" form:"profile"`
	Version string `json:"version" form:"version"`
}

type sslSuggestForm struct {
	Identifiers []string `json:"identifiers" form:"identifiers"`
}

type sslAssignForm struct {
	Profile string   `json:"profile" form:"profile"`
	Targets []string `json:"targets" form:"targets"`
}

func (a *SettingController) sslStatus(c *gin.Context) {
	st, err := (&ssl.SSLService{}).Status(c.Query("profile"))
	if err != nil {
		pureJsonMsg(c, http.StatusOK, false, err.Error())
		return
	}
	jsonObj(c, st, nil)
}

func (a *SettingController) sslRunState(c *gin.Context) {
	jsonObj(c, (&ssl.SSLService{}).RunState(), nil)
}

func (a *SettingController) sslPreflight(c *gin.Context) {
	var req ssl.SSLPreflightRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		pureJsonMsg(c, http.StatusOK, false, err.Error())
		return
	}
	res, err := (&ssl.SSLService{}).Preflight(c.Query("profile"), req)
	if err != nil {
		pureJsonMsg(c, http.StatusOK, false, err.Error())
		return
	}
	jsonObj(c, res, nil)
}

func (a *SettingController) sslConsumers(c *gin.Context) {
	res, err := (&ssl.SSLService{}).Consumers(c.Query("profile"))
	if err != nil {
		pureJsonMsg(c, http.StatusOK, false, err.Error())
		return
	}
	jsonObj(c, res, nil)
}

func (a *SettingController) sslStart(c *gin.Context) {
	var body struct {
		ssl.SSLOperationRequest
		CloudflareToken string `json:"cloudflareToken"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		pureJsonMsg(c, http.StatusOK, false, err.Error())
		return
	}
	req := body.SSLOperationRequest
	req.CloudflareToken = body.CloudflareToken
	if err := (&ssl.SSLService{}).Start(req); err != nil {
		pureJsonMsg(c, http.StatusOK, false, err.Error())
		return
	}
	pureJsonMsg(c, http.StatusOK, true, "")
}

func (a *SettingController) sslUseManaged(c *gin.Context) {
	var req sslUseForm
	if err := c.ShouldBindJSON(&req); err != nil {
		pureJsonMsg(c, http.StatusOK, false, err.Error())
		return
	}
	if err := ssl.UseManaged(req.Profile, req.Target); err != nil {
		pureJsonMsg(c, http.StatusOK, false, err.Error())
		return
	}
	pureJsonMsg(c, http.StatusOK, true, "")
}

func (a *SettingController) sslUnassign(c *gin.Context) {
	var req sslAssignForm
	if err := c.ShouldBindJSON(&req); err != nil {
		pureJsonMsg(c, http.StatusOK, false, err.Error())
		return
	}
	if err := (&ssl.SSLService{}).Unassign(req.Targets); err != nil {
		pureJsonMsg(c, http.StatusOK, false, err.Error())
		return
	}
	pureJsonMsg(c, http.StatusOK, true, "")
}

func (a *SettingController) sslSuggest(c *gin.Context) {
	var req sslSuggestForm
	if err := c.ShouldBindJSON(&req); err != nil {
		pureJsonMsg(c, http.StatusOK, false, err.Error())
		return
	}
	jsonObj(c, (&ssl.SSLService{}).Suggest(req.Identifiers), nil)
}

func (a *SettingController) sslNickname(c *gin.Context) {
	var req sslNicknameForm
	if err := c.ShouldBindJSON(&req); err != nil {
		pureJsonMsg(c, http.StatusOK, false, err.Error())
		return
	}
	if err := ssl.SetSSLNickname(req.Profile, req.Nickname); err != nil {
		pureJsonMsg(c, http.StatusOK, false, err.Error())
		return
	}
	pureJsonMsg(c, http.StatusOK, true, "")
}

func (a *SettingController) sslAutoRenew(c *gin.Context) {
	var req sslAutoRenewForm
	if err := c.ShouldBindJSON(&req); err != nil {
		pureJsonMsg(c, http.StatusOK, false, err.Error())
		return
	}
	if err := ssl.SetSSLAutoRenew(req.Profile, req.Enabled); err != nil {
		pureJsonMsg(c, http.StatusOK, false, err.Error())
		return
	}
	pureJsonMsg(c, http.StatusOK, true, "")
}

func (a *SettingController) sslDeleteProfile(c *gin.Context) {
	var req sslProfileForm
	if err := c.ShouldBindJSON(&req); err != nil {
		pureJsonMsg(c, http.StatusOK, false, err.Error())
		return
	}
	if err := ssl.DeleteSSLProfile(req.Profile); err != nil {
		pureJsonMsg(c, http.StatusOK, false, err.Error())
		return
	}
	pureJsonMsg(c, http.StatusOK, true, "")
}

func (a *SettingController) sslRollback(c *gin.Context) {
	var req sslRollbackForm
	if err := c.ShouldBindJSON(&req); err != nil {
		pureJsonMsg(c, http.StatusOK, false, err.Error())
		return
	}
	if err := (&ssl.SSLService{}).Rollback(req.Profile, req.Version); err != nil {
		pureJsonMsg(c, http.StatusOK, false, err.Error())
		return
	}
	pureJsonMsg(c, http.StatusOK, true, "")
}
