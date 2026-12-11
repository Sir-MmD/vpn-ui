package controller

import (
	"encoding/json"
	"net/http"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/vpngre"
	"github.com/mhsanaei/3x-ui/v3/internal/vpnikv2"
	"github.com/mhsanaei/3x-ui/v3/internal/vpnl2tp"
	"github.com/mhsanaei/3x-ui/v3/internal/vpnopenconnect"
	"github.com/mhsanaei/3x-ui/v3/internal/vpnopenvpn"
	"github.com/mhsanaei/3x-ui/v3/internal/vpnpptp"
	"github.com/mhsanaei/3x-ui/v3/internal/vpnproto"
	"github.com/mhsanaei/3x-ui/v3/internal/vpnssh"
	"github.com/mhsanaei/3x-ui/v3/internal/vpnsstp"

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
	g.GET("/:slug/status", a.status)
	g.POST("/:slug/validate", a.validate)
	g.POST("/:slug/certificates", a.certificates)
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

func (a *ProtocolController) certificates(c *gin.Context) {
	switch model.Protocol(c.Param("slug")) {
	case model.OpenVPN:
		ca, caKey, cert, key, tc, err := (&vpnopenvpn.OpenVpnService{}).GenerateSelfSignedCA()
		if err != nil {
			pureJsonMsg(c, http.StatusInternalServerError, false, err.Error())
			return
		}
		jsonObj(c, gin.H{
			"caCert": ca, "caKey": caKey, "serverCert": cert, "serverKey": key, "tlsCrypt": tc,
		}, nil)
	case model.OpenConnect:
		cert, key, err := (&vpnopenconnect.OcservService{}).GenerateSelfSignedCert("")
		if err != nil {
			pureJsonMsg(c, http.StatusInternalServerError, false, err.Error())
			return
		}
		jsonObj(c, gin.H{"certificate": cert, "key": key}, nil)
	case model.SSTP:
		cert, key, err := (&vpnsstp.SstpService{}).GenerateSelfSignedCert("")
		if err != nil {
			pureJsonMsg(c, http.StatusInternalServerError, false, err.Error())
			return
		}
		jsonObj(c, gin.H{"certificate": cert, "key": key}, nil)
	case model.IKEv2:
		cert, key, ca, err := (&vpnikv2.Ikev2Service{}).GenerateSelfSignedCert("")
		if err != nil {
			pureJsonMsg(c, http.StatusInternalServerError, false, err.Error())
			return
		}
		jsonObj(c, gin.H{"certificate": cert, "key": key, "caCert": ca}, nil)
	default:
		pureJsonMsg(c, http.StatusNotFound, false, "certificate generation is not available for this protocol")
	}
}

func (a *ProtocolController) status(c *gin.Context) {
	switch model.Protocol(c.Param("slug")) {
	case model.GRE:
		jsonObj(c, vpngre.RuntimeStatus(), nil)
	case model.OpenVPN:
		jsonObj(c, vpnopenvpn.RuntimeStatus(), nil)
	case model.OpenConnect:
		jsonObj(c, vpnopenconnect.RuntimeStatus(), nil)
	case model.SSTP:
		jsonObj(c, vpnsstp.RuntimeStatus(), nil)
	case model.PPTP:
		jsonObj(c, vpnpptp.RuntimeStatus(), nil)
	case model.L2TP:
		jsonObj(c, vpnl2tp.RuntimeStatus(), nil)
	case model.IKEv2:
		jsonObj(c, vpnikv2.RuntimeStatus(), nil)
	case model.SSH:
		jsonObj(c, vpnssh.RuntimeStatus(), nil)
	default:
		pureJsonMsg(c, http.StatusNotFound, false, "no runtime status for this protocol")
	}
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
