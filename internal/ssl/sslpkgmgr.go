package ssl

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// The minimal slice of host package management acmedeps.go needs.
//
// v1 kept a full packageManager in internal/web/service for libreswan and kernel
// modules. That subsystem is not part of this package, so only the operations
// EnsureAcmeDeps uses are reproduced here: detect the manager, install a package,
// and poke systemd. Nothing here tracks package ownership.

type sslPackageManager struct {
	name    string
	env     []string
	refresh []string
	install []string
}

func sslCommandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// sslDetectPackageManager returns the host's package manager, or nil if none of
// the supported ones is present. Detection is by which tool exists, so it works
// across Debian/Ubuntu (apt), Fedora/RHEL 8+ (dnf), RHEL/CentOS 7 (yum),
// openSUSE (zypper), Arch (pacman) and Alpine (apk).
func sslDetectPackageManager() *sslPackageManager {
	switch {
	case sslCommandExists("apt-get"):
		return &sslPackageManager{
			name:    "apt",
			env:     []string{"DEBIAN_FRONTEND=noninteractive"},
			refresh: []string{"apt-get", "update"},
			install: []string{
				"apt-get", "install", "-y",
				"-o", "Dpkg::Options::=--force-confold",
				"-o", "Dpkg::Options::=--force-confdef",
			},
		}
	case sslCommandExists("dnf"):
		return &sslPackageManager{name: "dnf", install: []string{"dnf", "install", "-y"}}
	case sslCommandExists("yum"):
		return &sslPackageManager{name: "yum", install: []string{"yum", "install", "-y"}}
	case sslCommandExists("zypper"):
		return &sslPackageManager{name: "zypper", install: []string{"zypper", "--non-interactive", "install"}}
	case sslCommandExists("pacman"):
		return &sslPackageManager{
			name:    "pacman",
			refresh: []string{"pacman", "-Sy", "--noconfirm"},
			install: []string{"pacman", "-S", "--needed", "--noconfirm"},
		}
	case sslCommandExists("apk"):
		return &sslPackageManager{
			name:    "apk",
			refresh: []string{"apk", "update"},
			install: []string{"apk", "add"},
		}
	default:
		return nil
	}
}

// installPackage refreshes the index (when the manager needs it) and installs the
// package, returning the combined command output alongside any error. Best-effort
// refresh: an install can still succeed from a warm cache if the refresh fails.
func (pm *sslPackageManager) installPackage(pkg string) (string, error) {
	var log strings.Builder
	if len(pm.refresh) > 0 {
		refresh := exec.CommandContext(context.Background(), pm.refresh[0], pm.refresh[1:]...)
		refresh.Env = append(os.Environ(), pm.env...)
		rout, _ := refresh.CombinedOutput()
		log.WriteString("$ " + strings.Join(pm.refresh, " ") + "\n")
		log.Write(rout)
	}
	args := append(append([]string{}, pm.install[1:]...), pkg)
	cmd := exec.CommandContext(context.Background(), pm.install[0], args...)
	cmd.Env = append(os.Environ(), pm.env...)
	out, err := cmd.CombinedOutput()
	log.WriteString("\n$ " + pm.install[0] + " " + strings.Join(args, " ") + "\n")
	log.Write(out)
	if err != nil {
		return log.String(), fmt.Errorf("%w: %s", err, sslLastNonEmptyLine(string(out)))
	}
	return log.String(), nil
}

func sslLastNonEmptyLine(s string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if t := strings.TrimSpace(lines[i]); t != "" {
			return t
		}
	}
	return ""
}

func sslSystemctl(args ...string) (string, error) {
	out, err := exec.CommandContext(context.Background(), "systemctl", args...).CombinedOutput()
	return string(out), err
}
