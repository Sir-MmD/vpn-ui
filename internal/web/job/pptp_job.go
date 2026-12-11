package job

import (
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/vpnpptp"
)

type PptpJob struct{}

func NewPptpJob() *PptpJob { return &PptpJob{} }

func (j *PptpJob) Run() {
	if err := vpnpptp.Reconcile(); err != nil {
		logger.Warning("PPTP reconcile:", err)
	}
}
