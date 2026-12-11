package job

import (
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/vpngre"
)

// GreJob reconciles GRE netdevs, addresses, routes and nftables on the panel's
// traffic cadence. It is daemon-less: the kernel's ip_gre module is the data
// plane, so a tick is just a netlink/DB diff.
type GreJob struct{}

func NewGreJob() *GreJob { return &GreJob{} }

func (j *GreJob) Run() {
	if err := vpngre.Reconcile(); err != nil {
		logger.Warning("GRE reconcile:", err)
	}
}
