package vpngre

import (
	"context"
	"os/exec"
	"strings"
)

// swanctlConfDir is the shared strongSwan conf.d directory. GRE-over-IPsec
// renders one file per inbound here; the IKEv2/L2TP services own the charon
// process itself, which lands in Phase 10.
const swanctlConfDir = "/etc/swanctl/conf.d"

// applyCoreConfigOverride is the core-config-editor hook. The v3 port has not
// ported the generic override store yet, so the generated body is used as-is.
func applyCoreConfigOverride(protocol string, inboundID int, file, body string) string {
	_ = protocol
	_ = inboundID
	_ = file
	return body
}

// syncCharon loads the shared charon connection set when swanctl exists. GRE
// itself does not start charon; IKEv2/L2TP own that lifecycle. A missing binary
// or failed load is logged by the caller and never blocks the GRE data plane.
func syncCharon() error {
	path, err := exec.LookPath("swanctl")
	if err != nil {
		return nil
	}
	out, err := exec.CommandContext(context.Background(), path, "--load-all").CombinedOutput()
	if err != nil {
		return &charonSyncError{msg: strings.TrimSpace(string(out)), err: err}
	}
	return nil
}

type charonSyncError struct {
	msg string
	err error
}

func (e *charonSyncError) Error() string {
	if e.msg == "" {
		return e.err.Error()
	}
	return e.err.Error() + ": " + e.msg
}

func (e *charonSyncError) Unwrap() error { return e.err }
