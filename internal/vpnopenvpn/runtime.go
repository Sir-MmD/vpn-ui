package vpnopenvpn

import (
	"sync"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

var (
	defaultOnce sync.Once
	defaultSvc  *OpenVpnService
)

// Default returns the process-wide OpenVPN service.
func Default() *OpenVpnService {
	defaultOnce.Do(func() {
		svc := &OpenVpnService{}
		svc.nftService = &nftApplier{svc: svc}
		defaultSvc = svc
	})
	return defaultSvc
}

// Init brings OpenVPN up on startup. Best-effort: a panel without root or a
// bundled openvpn logs and keeps serving.
func Init() {
	Default().InitOpenVpn()
}

// Reconcile refreshes configs, nft rules and daemon processes from DB state. It
// preserves live leases; RestartServices only restarts processes whose config
// hash changed.
func Reconcile() error {
	svc := Default()
	if err := svc.GenerateAllConfigs(true); err != nil {
		return err
	}
	if err := svc.SetupRouting(); err != nil {
		return err
	}
	return svc.RestartServices()
}

// DokodemoConfig is the paired Xray dokodemo-door inbound for one OpenVPN
// inbound; TPROXY feeds the tun traffic into Xray's router.
func DokodemoConfig(inbound *model.Inbound) *xray.InboundConfig {
	if inbound == nil {
		return nil
	}
	return Default().GetDokodemoConfig(inbound)
}
