package job

import (
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/vpnopenconnect"
)

type OpenConnectJob struct{}

func NewOpenConnectJob() *OpenConnectJob { return &OpenConnectJob{} }

func (j *OpenConnectJob) Run() {
	if err := vpnopenconnect.Reconcile(); err != nil {
		logger.Warning("OpenConnect reconcile:", err)
	}
}
