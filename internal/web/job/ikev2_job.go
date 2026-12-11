package job

import (
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/vpnikv2"
)

type Ikev2Job struct{}

func NewIkev2Job() *Ikev2Job { return &Ikev2Job{} }

func (j *Ikev2Job) Run() {
	if err := vpnikv2.Reconcile(); err != nil {
		logger.Warning("IKEv2 reconcile:", err)
	}
}
