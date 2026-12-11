package vpngre

import (
	"net"
	"testing"
)

func TestComputeVpnClientIP(t *testing.T) {
	ranges := []string{"10.9.1.2-10.9.1.4", "10.9.2.2-10.9.2.3"}
	cases := []struct {
		index int
		want  string
	}{
		{0, "10.9.1.2"},
		{1, "10.9.1.3"},
		{2, "10.9.1.4"},
		{3, "10.9.2.2"},
		{4, "10.9.2.3"},
		{5, ""},
	}
	for _, tc := range cases {
		got := computeVpnClientIP(ranges, 1, tc.index, "gre")
		gotStr := ""
		if got != nil {
			gotStr = got.String()
		}
		if gotStr != tc.want {
			t.Fatalf("index %d = %q, want %q", tc.index, gotStr, tc.want)
		}
	}
	// No stored ranges: fall back to the deterministic 10.9.<id> block.
	got := computeVpnClientIP(nil, 7, 0, "gre")
	if !got.Equal(net.ParseIP("10.9.7.2")) {
		t.Fatalf("fallback = %v, want 10.9.7.2", got)
	}
}

func TestPppSubnetsOrDefault(t *testing.T) {
	got := pppSubnetsOrDefault([]string{"10.9.4.2-10.9.4.254", "10.9.4.10-10.9.4.20", "10.9.5.2-10.9.5.254"}, "gre", 3)
	if len(got) != 2 || got[0] != "10.9.4" || got[1] != "10.9.5" {
		t.Fatalf("subnets = %v", got)
	}
	got = pppSubnetsOrDefault(nil, "gre", 3)
	if len(got) != 1 || got[0] != "10.9.3" {
		t.Fatalf("fallback = %v", got)
	}
}

func TestSlotOr(t *testing.T) {
	s := 4
	if got := slotOr(&s, 9); got != 4 {
		t.Fatalf("slot = %d, want 4", got)
	}
	if got := slotOr(nil, 9); got != 9 {
		t.Fatalf("fallback slot = %d, want 9", got)
	}
	neg := -1
	if got := slotOr(&neg, 9); got != 9 {
		t.Fatalf("negative slot = %d, want fallback 9", got)
	}
}

func TestWgcEffectiveK(t *testing.T) {
	cases := []struct {
		in   *int
		want int
	}{
		{nil, 1},
		{intPtr(0), 64},
		{intPtr(1), 1},
		{intPtr(8), 8},
		{intPtr(100), 64},
		{intPtr(-3), 1},
	}
	for _, tc := range cases {
		if got := wgcEffectiveK(tc.in); got != tc.want {
			t.Fatalf("wgcEffectiveK(%v) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestVpnAccountBlock(t *testing.T) {
	subnets := []string{"10.9.1", "10.9.2"}
	sub, host, ok := vpnAccountBlock(subnets, 0, 4)
	if !ok || sub != "10.9.1" || host != 4 {
		t.Fatalf("account 0 = %q .%d ok=%v", sub, host, ok)
	}
	sub, host, ok = vpnAccountBlock(subnets, 62, 4)
	if !ok || sub != "10.9.2" || host != 4 {
		t.Fatalf("account 62 = %q .%d ok=%v", sub, host, ok)
	}
	if _, _, ok := vpnAccountBlock(subnets, 124, 4); ok {
		t.Fatal("account 124 should be past a 2x/24 K=4 pool")
	}
}

func TestPow2Helpers(t *testing.T) {
	if nextPow2(1) != 1 || nextPow2(3) != 4 || nextPow2(5) != 8 || nextPow2(64) != 64 {
		t.Fatal("nextPow2 returned the wrong power")
	}
	if log2i(1) != 0 || log2i(4) != 2 || log2i(64) != 6 {
		t.Fatal("log2i returned the wrong exponent")
	}
}

func intPtr(v int) *int { return &v }
