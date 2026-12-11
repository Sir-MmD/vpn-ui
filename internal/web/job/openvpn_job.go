package job

import (
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/vpnopenvpn"
)

// OpenVpnJob reconciles OpenVPN configs, nft/TPROXY and the supervised daemon
// processes. Configs are regenerated with leases preserved; only processes
// whose config hash changed are restarted.
type OpenVpnJob struct{}

func NewOpenVpnJob() *OpenVpnJob { return &OpenVpnJob{} }

func (j *OpenVpnJob) Run() {
	if err := vpnopenvpn.Reconcile(); err != nil {
		logger.Warning("OpenVPN reconcile:", err)
	}
}
