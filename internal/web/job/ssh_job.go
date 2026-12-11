package job

import (
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/vpnssh"
)

// SshJob reconciles the in-process SSH listeners and enforces disabled accounts.
// Byte accounting is folded into XrayTrafficJob, where it can be de-duplicated
// against Xray's own socks-user counters.
type SshJob struct{}

func NewSshJob() *SshJob { return &SshJob{} }

func (j *SshJob) Run() {
	if err := vpnssh.Reconcile(); err != nil {
		logger.Warning("SSH reconcile:", err)
	}
}
