package controller

import (
	"encoding/json"
	"net/http"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/vpnproto"

	"github.com/gin-gonic/gin"
)

// ProtocolController exposes the custom-protocol registry to the frontend.
type ProtocolController struct{}

func NewProtocolController(g *gin.RouterGroup) *ProtocolController {
	a := &ProtocolController{}
	a.initRouter(g)
	return a
}

func (a *ProtocolController) initRouter(g *gin.RouterGroup) {
	g.GET("", a.list)
	g.GET("/:slug", a.get)
	g.POST("/:slug/validate", a.validate)
}

func (a *ProtocolController) list(c *gin.Context) {
	jsonObj(c, vpnproto.List(), nil)
}

func (a *ProtocolController) get(c *gin.Context) {
	def, ok := vpnproto.Get(model.Protocol(c.Param("slug")))
	if !ok {
		pureJsonMsg(c, http.StatusNotFound, false, "unknown protocol")
		return
	}
	jsonObj(c, def, nil)
}

// validate lets the inbound form check settings before a save. It accepts either
// the settings object itself or {"settings": {...}}.
func (a *ProtocolController) validate(c *gin.Context) {
	raw, err := c.GetRawData()
	if err != nil {
		pureJsonMsg(c, http.StatusBadRequest, false, err.Error())
		return
	}
	var wrapper struct {
		Settings json.RawMessage `json:"settings"`
	}
	if err := json.Unmarshal(raw, &wrapper); err == nil && len(wrapper.Settings) > 0 {
		raw = wrapper.Settings
	}
	if err := vpnproto.Validate(model.Protocol(c.Param("slug")), string(raw)); err != nil {
		pureJsonMsg(c, http.StatusBadRequest, false, err.Error())
		return
	}
	jsonObj(c, gin.H{"valid": true}, nil)
}
