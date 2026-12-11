package vpnopenconnect

import (
	"strings"
	"testing"
)

func TestRenderOcservNft(t *testing.T) {
	script := renderOcservNft([]ocservNftPlan{
		{Iface: "ocserv-2", Subnet: "10.4.2.0/24", Port: 12302},
		{Iface: "ocserv-1", Subnet: "10.4.1.0/24", Port: 12301},
	})
	if !strings.Contains(script, "add table inet vpnopenconnect") {
		t.Fatal("missing table")
	}
	if !strings.Contains(script, `iifname "ocserv-1" ip saddr 10.4.1.0/24`) ||
		!strings.Contains(script, `iifname "ocserv-2" ip saddr 10.4.2.0/24`) {
		t.Fatalf("rules missing:\n%s", script)
	}
	if strings.Index(script, "ocserv-1") > strings.Index(script, "ocserv-2") {
		t.Fatalf("rules not sorted:\n%s", script)
	}
	if !strings.Contains(script, "tproxy ip to :12301") || !strings.Contains(script, "tproxy ip to :12302") {
		t.Fatalf("ports missing:\n%s", script)
	}
}
