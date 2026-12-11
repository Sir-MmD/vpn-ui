package ssl

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/config"
)

// Taking over certificates the panel is already serving but does not own.
//
// PHASE 12a SCOPE: detection and naming only. Reading what is on disk and
// deciding whether it is already managed are local, side-effect-free operations,
// so Status can report an accurate "Adoptable" list from day one. The WRITE side
// (AdoptCertificate, which re-points listeners and copies acme.sh state) is
// deliberately not ported yet; it needs the settings write path plus the acme
// state carry-over, and it is better added as a single reviewed unit in Phase
// 12b than half-wired here.

const (
	sslLegacyCertName = "fullchain.pem"
	sslLegacyKeyName  = "privkey.pem"
)

// SSLAdoptable is one certificate on disk that the manager could take over.
type SSLAdoptable struct {
	CertPath string `json:"certPath"`
	KeyPath  string `json:"keyPath"`

	// Source says where it came from, in words, so the card can explain itself.
	Source string `json:"source"`

	// SuggestedName is the profile slug adoption would use by default.
	SuggestedName string `json:"suggestedName"`

	// UsedByPanel / UsedBySub: adopting one a listener already serves is the common
	// case and re-points that listener; adopting one nothing serves just files it.
	UsedByPanel bool `json:"usedByPanel"`
	UsedBySub   bool `json:"usedBySub"`

	// HasAcmeState reports whether the legacy acme home holds renewal state for
	// this certificate. False means adoption can carry the material but not the
	// ability to renew it.
	HasAcmeState bool `json:"hasAcmeState"`

	Info *SSLCertInfo `json:"info,omitempty"`
}

// sslLegacyAcmeHome is where the shell flow keeps acme.sh. Same expression
// sslacme.go's adoptLegacyAccount uses.
func sslLegacyAcmeHome() string {
	return filepath.Join(sslHomeDir(), ".acme.sh")
}

// sslManagedRoots is every directory a managed profile lives under, so a candidate
// already inside one is never offered for adoption.
//
// Resolved from the filesystem, never through ListSSLProfiles: that one reads the
// settings table to say which listener serves what, and containment must not depend
// on a database being up.
func sslManagedRoots() []string {
	names := SSLProfileNames()
	roots := make([]string, 0, len(names))
	for _, name := range names {
		if root, err := SSLProfileRoot(name); err == nil {
			roots = append(roots, root)
		}
	}
	return roots
}

func sslInsideManagedStore(path string) bool {
	clean := filepath.Clean(path)
	for _, root := range sslManagedRoots() {
		rel, err := filepath.Rel(filepath.Clean(root), clean)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// DetectAdoptableCertificates lists usable pairs on disk that no managed profile
// owns: whatever the two listeners currently point at, plus the legacy shell flow's
// landing spot even when nothing is pointed at it yet.
//
// A pair that does not parse is skipped silently rather than offered: the card would
// promise something adoption is going to refuse anyway.
func DetectAdoptableCertificates() []SSLAdoptable {
	panelCert, _ := sslReadSetting(sslSettingPanelCertFile)
	panelKey, _ := sslReadSetting(sslSettingPanelKeyFile)
	subCert, _ := sslReadSetting(sslSettingSubCertFile)
	subKey, _ := sslReadSetting(sslSettingSubKeyFile)

	certDir := filepath.Join(config.GetDBFolderPath(), "cert")

	type candidate struct{ cert, key, source string }
	candidates := []candidate{
		{panelCert, panelKey, "in use by the panel, issued outside the manager"},
		{subCert, subKey, "in use by the subscription server, issued outside the manager"},
		{
			filepath.Join(certDir, sslLegacyCertName),
			filepath.Join(certDir, sslLegacyKeyName),
			"installed by deploy.sh / the vpn-ui menu",
		},
	}

	// Certificates a profile already holds. Adoption COPIES the material, so the
	// original file stays where it was; without this the certificate an operator
	// just adopted would come straight back as something to adopt.
	adopted := make(map[string]bool)
	for _, p := range ListSSLProfiles() {
		if p.Active != nil {
			adopted[sslCertIdentity(p.Active)] = true
		}
	}

	seen := make(map[string]bool)
	var out []SSLAdoptable
	for _, c := range candidates {
		cert, key := strings.TrimSpace(c.cert), strings.TrimSpace(c.key)
		if cert == "" || key == "" || sslInsideManagedStore(cert) {
			continue
		}
		clean := filepath.Clean(cert)
		if seen[clean] {
			continue
		}
		seen[clean] = true

		info, err := InspectCertPair(cert, key)
		if err != nil || info == nil {
			continue
		}
		if adopted[sslCertIdentity(info)] {
			continue
		}
		out = append(out, SSLAdoptable{
			CertPath:      cert,
			KeyPath:       key,
			Source:        c.source,
			SuggestedName: SSLProfileNameFor(info.Identifiers),
			UsedByPanel:   samePath(panelCert, cert),
			UsedBySub:     samePath(subCert, cert),
			HasAcmeState:  sslLegacyAcmeStateDir(info.Identifiers) != "",
			Info:          info,
		})
	}
	return out
}

// sslCertIdentity is "the same certificate", for deciding whether a file on disk is
// one a profile already holds.
//
// Serial plus issuer, not the path and not the identifier set: a renewal for the same
// names is a DIFFERENT certificate and should be offered, while the same certificate
// reachable by two paths is one thing. Serials are only unique per issuer, hence both.
func sslCertIdentity(info *SSLCertInfo) string {
	if info == nil {
		return ""
	}
	return info.Issuer + "|" + info.Serial
}

// SSLProfileNameFor derives a profile slug from a certificate's own names, so an
// operator adopting one never has to invent a name for it.
//
// The slug rules are the strict ones NormalizeSSLProfile enforces, so a dotted host
// becomes panel-example-com. A name too long to fit keeps its readable head and
// takes a short hash of the full identifier so two long neighbours cannot collide.
func SSLProfileNameFor(identifiers []string) string {
	primary := ""
	if len(identifiers) > 0 {
		primary = strings.TrimSpace(identifiers[0])
	}
	if primary == "" {
		return "imported"
	}
	// A WILDCARD IS ITS OWN CERTIFICATE, and must not share a store with the bare
	// name. Every non-alphanumeric turns into a dash below and the leading run is
	// then trimmed, so "*.example.com" and "example.com" both slugged to
	// "example-com": issuing for one silently took over the other's store, moved
	// the active link, and re-pointed whatever listener was serving it. They are
	// separate certificates covering different names (a wildcard does NOT cover
	// the bare domain), so they get separate stores.
	// The hash below disambiguates names too long to slug, so it is taken over the
	// identifier AS GIVEN, asterisk included.
	original := primary
	wildcard := strings.HasPrefix(primary, "*.")
	if wildcard {
		primary = strings.TrimPrefix(primary, "*.")
	}
	var b strings.Builder
	if wildcard {
		b.WriteString("wildcard-")
	}
	for _, r := range strings.ToLower(primary) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		slug = "imported"
	}
	if len(slug) > 32 {
		sum := sha256.Sum256([]byte(original))
		slug = slug[:27] + "-" + hex.EncodeToString(sum[:2])
	}
	// "default" is the reserved profile at the original root; a wildcard cert whose
	// name happens to slug to it must not silently overwrite that store.
	if slug == SSLDefaultProfile {
		slug = "default-imported"
	}
	return slug
}

// sslLegacyAcmeStateDir returns the legacy acme.sh directory holding renewal state
// for these identifiers, or "" when there is none.
//
// acme.sh names the directory after the FIRST -d it was given, with an _ecc suffix
// for an EC key, which is why both spellings are probed.
func sslLegacyAcmeStateDir(identifiers []string) string {
	if len(identifiers) == 0 {
		return ""
	}
	primary := strings.TrimSpace(identifiers[0])
	if primary == "" {
		return ""
	}
	home := sslLegacyAcmeHome()
	for _, name := range []string{primary, primary + "_ecc"} {
		dir := filepath.Join(home, name)
		// The .conf is what --renew actually reads; a bare directory is not state.
		if st, err := os.Stat(filepath.Join(dir, primary+".conf")); err == nil && !st.IsDir() {
			return dir
		}
	}
	return ""
}

// SSLLegacyRenewalInstalled reports whether acme.sh's own cron entry is still there.
//
// Two schedulers is the state worth naming: the panel's job renews into the store
// while acme.sh's cron renews into the old path, and whichever the listeners are NOT
// pointed at is doing nothing but spending rate limit.
func SSLLegacyRenewalInstalled() bool {
	out, err := exec.CommandContext(context.Background(), "crontab", "-l").Output()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), ".acme.sh")
}
