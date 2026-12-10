package controller

import (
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
}

func (a *ProtocolController) list(c *gin.Context) {
	jsonObj(c, vpnproto.List(), nil)
}

func (a *ProtocolController) get(c *gin.Context) {
	def, ok := vpnproto.Get(model.Protocol(c.Param("slug")))
	if !ok {
		pureJsonMsg(c, 404, false, "unknown protocol")
		return
	}
	jsonObj(c, def, nil)
}
