package ssl

import (
	"fmt"
	"strings"
)

// UseManaged points a listener at the profile's stable active certificate paths.
// target is "panel" or "sub". The store's symlinks keep those paths valid across
// renewals, so this is a one-time assignment rather than a per-version copy.
func UseManaged(profile, target string) error {
	st, err := (&SSLService{}).Status(profile)
	if err != nil {
		return err
	}
	if st.Active == nil {
		return fmt.Errorf("ssl: profile %q has no active certificate", profile)
	}
	certPath, keyPath := st.CertPath, st.KeyPath
	switch strings.TrimSpace(target) {
	case "panel":
		if err := sslWriteSetting(sslSettingPanelCertFile, certPath); err != nil {
			return err
		}
		return sslWriteSetting(sslSettingPanelKeyFile, keyPath)
	case "sub":
		if err := sslWriteSetting(sslSettingSubCertFile, certPath); err != nil {
			return err
		}
		return sslWriteSetting(sslSettingSubKeyFile, keyPath)
	default:
		return fmt.Errorf("ssl: unknown target %q (want panel or sub)", target)
	}
}
