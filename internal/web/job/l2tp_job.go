package job

import (
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/vpnl2tp"
)

type L2tpJob struct{}

func NewL2tpJob() *L2tpJob { return &L2tpJob{} }

func (j *L2tpJob) Run() {
	if err := vpnl2tp.Reconcile(); err != nil {
		logger.Warning("L2TP reconcile:", err)
	}
}
