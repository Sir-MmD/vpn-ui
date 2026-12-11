package vpngre

import (
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestGreNames(t *testing.T) {
	name := greP2pName(123, 4, 2)
	if !strings.HasPrefix(name, "gre123_4_2") || len(name) > 15 {
		t.Fatalf("greP2pName = %q", name)
	}
	long := greP2pName(999999, 254, 63)
	if len(long) > 15 || !strings.HasPrefix(long, "gre") {
		t.Fatalf("hashed greP2pName = %q (len %d)", long, len(long))
	}
	cat := greCatName(net.ParseIP("192.0.2.10").To4())
	if len(cat) > 15 || !strings.HasPrefix(cat, "grecat") {
		t.Fatalf("greCatName = %q", cat)
	}
	if cat != greCatName(net.ParseIP("192.0.2.10").To4()) {
		t.Fatal("greCatName is not stable")
	}
	if greOwnedName("gre0") || greOwnedName("gre1") || greOwnedName("gre-office") {
		t.Fatal("foreign interface name accepted as owned")
	}
	if !greOwnedName(name) || !greOwnedName(cat) {
		t.Fatal("generated name not recognized as owned")
	}
}

func TestGreSettings(t *testing.T) {
	svc := &GreService{}
	inbound := &model.Inbound{
		Id:       3,
		Protocol: model.GRE,
		Settings: `{"ipRanges":["10.9.3.2-10.9.3.254"],"userLimit":4,"mtu":1400,"ttl":32}`,
	}
	settings, err := svc.parseSettings(inbound)
	if err != nil {
		t.Fatalf("parseSettings: %v", err)
	}
	if settings.effectiveMtu() != 1400 || settings.ttl() != 32 {
		t.Fatalf("mtu/ttl = %d/%d", settings.effectiveMtu(), settings.ttl())
	}
	if got := settings.effectiveRanges(); len(got) != 1 || got[0] != "10.9.3.2-10.9.3.254" {
		t.Fatalf("ranges = %v", got)
	}
	block, prefix := svc.greAccountBlock(inbound, settings, 0)
	if block != "10.9.3.4" || prefix != 30 {
		t.Fatalf("account block = %s/%d, want 10.9.3.4/30", block, prefix)
	}
	peers := svc.grePeerIPs(inbound, settings, 0)
	if len(peers) != 4 || peers[0] != "10.9.3.4" || peers[3] != "10.9.3.7" {
		t.Fatalf("peer IPs = %v", peers)
	}
}

func TestGreMtuDefaults(t *testing.T) {
	cases := []struct {
		settings greSettings
		want     int
	}{
		{greSettings{}, greKernelMtuRaw},
		{greSettings{FouEnable: true}, greKernelMtuFou},
		{greSettings{IpsecEnable: true, FouEnable: true}, greKernelMtuIpsec},
		{greSettings{Mtu: 1300, IpsecEnable: true}, 1300},
	}
	for _, tc := range cases {
		if got := tc.settings.effectiveMtu(); got != tc.want {
			t.Fatalf("effectiveMtu(%+v) = %d, want %d", tc.settings, got, tc.want)
		}
	}
}

func TestGreDokodemoConfig(t *testing.T) {
	svc := &GreService{}
	cfg := svc.GetDokodemoConfig(&model.Inbound{Id: 7, Tag: "gre-site"})
	if cfg == nil {
		t.Fatal("nil dokodemo config")
	}
	if cfg.Port != 12307 || cfg.Tag != "gre-site" || cfg.Protocol != "dokodemo-door" {
		t.Fatalf("config = %+v", cfg)
	}
}

func TestGreOwnershipFailsClosed(t *testing.T) {
	oldPath := ownPath
	ownPath = t.TempDir() + "/ownership.json"
	t.Cleanup(func() { ownPath = oldPath; ownManifest = map[string]map[string]string{}; ownLoad = sync.Once{} })
	if !ownForbidsDelete(ownIface, "gre1_0_0") {
		t.Fatal("unknown interface must be treated as foreign")
	}
	ownIfaceCreated("gre1_0_0", "gre")
	if ownForbidsDelete(ownIface, "gre1_0_0") {
		t.Fatal("claimed interface is still foreign")
	}
	ownRemoveEntry(ownIface, "gre1_0_0")
	if !ownForbidsDelete(ownIface, "gre1_0_0") {
		t.Fatal("removed interface is still claimed")
	}
}
