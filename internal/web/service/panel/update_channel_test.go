package panel

import "testing"

func TestPanelUpdateChannelDefaultsToUpstream(t *testing.T) {
	t.Setenv("XUI_UPDATE_REPO", "")
	t.Setenv("XUI_REPO", "")
	t.Setenv("XUI_UPDATE_REF", "")

	if got, want := panelUpdaterURL(), "https://raw.githubusercontent.com/MHSanaei/3x-ui/main/update.sh"; got != want {
		t.Fatalf("panelUpdaterURL = %q, want %q", got, want)
	}
	if got, want := panelReleaseAPIURL(""), "https://api.github.com/repos/MHSanaei/3x-ui/releases/latest"; got != want {
		t.Fatalf("panelReleaseAPIURL(\"\") = %q, want %q", got, want)
	}
	if got, want := panelReleaseAPIURL("dev-latest"), "https://api.github.com/repos/MHSanaei/3x-ui/releases/tags/dev-latest"; got != want {
		t.Fatalf("panelReleaseAPIURL(dev-latest) = %q, want %q", got, want)
	}
}

func TestPanelUpdateChannelForkOverride(t *testing.T) {
	t.Setenv("XUI_UPDATE_REPO", "zeotrix/vpn-ui")
	t.Setenv("XUI_REPO", "")
	t.Setenv("XUI_UPDATE_REF", "v3-port")

	if got, want := panelUpdaterURL(), "https://raw.githubusercontent.com/zeotrix/vpn-ui/v3-port/update.sh"; got != want {
		t.Fatalf("panelUpdaterURL = %q, want %q", got, want)
	}
	if got, want := panelReleaseAPIURL(""), "https://api.github.com/repos/zeotrix/vpn-ui/releases/latest"; got != want {
		t.Fatalf("panelReleaseAPIURL(\"\") = %q, want %q", got, want)
	}
}

func TestPanelUpdateChannelFallsBackToXUIRepo(t *testing.T) {
	t.Setenv("XUI_UPDATE_REPO", "")
	t.Setenv("XUI_REPO", "Sir-MmD/vpn-ui")
	t.Setenv("XUI_UPDATE_REF", "")

	if got, want := panelReleaseAPIURL(""), "https://api.github.com/repos/Sir-MmD/vpn-ui/releases/latest"; got != want {
		t.Fatalf("panelReleaseAPIURL(\"\") = %q, want %q", got, want)
	}
	if got, want := panelUpdaterURL(), "https://raw.githubusercontent.com/Sir-MmD/vpn-ui/main/update.sh"; got != want {
		t.Fatalf("panelUpdaterURL = %q, want %q", got, want)
	}
}
