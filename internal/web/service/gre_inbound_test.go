package service

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/dbtest"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

// TestGreInboundSurvivesTheInboundService guards the bridge between 3.x's
// client projection and vpn-ui's GRE settings. GRE stores its own clients[] with
// peer addresses; if the native client projection rewrites that array the
// tunnel loses its peer list.
func TestGreInboundSurvivesTheInboundService(t *testing.T) {
	dbtest.InitDB(t, filepath.Join(t.TempDir(), "x-ui.db"))
	svc := &InboundService{}
	settings := `{"ipRanges":["10.9.3.2-10.9.3.254"],"userLimit":2,"clients":[{"email":"gre@example.com","enable":true,"peers":[{"peerIp":"198.51.100.2","remark":"site-a"}]}]}`
	inbound := &model.Inbound{
		Remark:         "GRE test",
		Protocol:       model.GRE,
		Settings:       settings,
		StreamSettings: "{}",
		Tag:            "gre-test",
		Enable:         true,
	}
	added, _, err := svc.AddInbound(inbound)
	if err != nil {
		t.Fatalf("AddInbound(GRE): %v", err)
	}
	if added.Protocol != model.GRE {
		t.Fatalf("protocol = %q", added.Protocol)
	}
	if !strings.Contains(added.Settings, `"198.51.100.2"`) ||
		!strings.Contains(added.Settings, `"site-a"`) {
		t.Fatalf("GRE peer settings were rewritten:\n%s", added.Settings)
	}
	all, err := svc.GetAllInbounds()
	if err != nil {
		t.Fatalf("GetAllInbounds: %v", err)
	}
	found := false
	for _, in := range all {
		if in.Id == added.Id {
			found = true
			if !strings.Contains(in.Settings, `"198.51.100.2"`) {
				t.Fatalf("GRE settings lost on read:\n%s", in.Settings)
			}
		}
	}
	if !found {
		t.Fatal("GRE inbound missing from GetAllInbounds")
	}

	var rec model.ClientRecord
	if err := database.GetDB().Where("email = ?", "gre@example.com").First(&rec).Error; err != nil {
		t.Fatalf("GRE client record missing: %v", err)
	}
	if !rec.Enable {
		t.Fatal("GRE client record was created disabled")
	}
	var traffic xray.ClientTraffic
	if err := database.GetDB().Where("email = ?", "gre@example.com").First(&traffic).Error; err != nil {
		t.Fatalf("GRE client traffic row missing: %v", err)
	}
	if traffic.InboundId != added.Id || !traffic.Enable {
		t.Fatalf("traffic row = %+v", traffic)
	}
	var memberships int64
	if err := database.GetDB().Model(&model.ClientInbound{}).
		Where("client_id = ? AND inbound_id = ?", rec.Id, added.Id).Count(&memberships).Error; err != nil {
		t.Fatalf("count membership: %v", err)
	}
	if memberships != 1 {
		t.Fatalf("GRE membership count = %d", memberships)
	}

	stored, err := svc.GetInbound(added.Id)
	if err != nil {
		t.Fatalf("GetInbound: %v", err)
	}
	stored.Remark = "GRE updated"
	stored.Settings = `{"ipRanges":["10.9.3.2-10.9.3.254"],"userLimit":2,"clients":[{"email":"gre@example.com","enable":true,"peers":[{"peerIp":"203.0.113.9","remark":"site-b"}]}]}`
	updated, _, err := svc.UpdateInbound(stored)
	if err != nil {
		t.Fatalf("UpdateInbound(GRE): %v", err)
	}
	if !strings.Contains(updated.Settings, `"203.0.113.9"`) ||
		!strings.Contains(updated.Settings, `"site-b"`) {
		t.Fatalf("GRE peer settings were rewritten on update:\n%s", updated.Settings)
	}
}
