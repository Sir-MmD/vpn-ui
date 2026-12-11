package vpngre

import (
	"strings"
	"testing"
)

func TestRenderGreNft(t *testing.T) {
	plans := []greNftPlan{{
		Port: 12301,
		View: GreNftView{
			Allowed: map[string][]string{
				"grecat1234": {"10.9.3.3", "10.9.3.2"},
				"gre1_0_0":   {"10.9.3.4"},
			},
			Blocked: []string{"10.9.3.8/30", "10.9.3.12/30"},
		},
	}}
	script := renderGreNft(plans)
	if !strings.Contains(script, "add table inet vpngre") {
		t.Fatal("missing table")
	}
	blockedAt := strings.Index(script, "ip saddr 10.9.3.8/30 drop")
	tproxyAt := strings.Index(script, "tproxy ip to :12301")
	if blockedAt < 0 || tproxyAt < 0 || blockedAt > tproxyAt {
		t.Fatalf("blocked rules must precede tproxy:\n%s", script)
	}
	if !strings.Contains(script, `iifname "grecat1234"`) || !strings.Contains(script, `iifname "gre1_0_0"`) {
		t.Fatalf("interfaces missing or unquoted:\n%s", script)
	}
	if strings.Index(script, "10.9.3.2") > strings.Index(script, "10.9.3.3") {
		t.Fatalf("allowed IPs are not sorted:\n%s", script)
	}
}
