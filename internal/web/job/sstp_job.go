package job

import (
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/vpnsstp"
)

type SstpJob struct{}

func NewSstpJob() *SstpJob { return &SstpJob{} }

func (j *SstpJob) Run() {
	if err := vpnsstp.Reconcile(); err != nil {
		logger.Warning("SSTP reconcile:", err)
	}
}
