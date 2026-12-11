package vpngre

import (
	"sync"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

var (
	defaultOnce sync.Once
	defaultSvc  *GreService
)

// Default returns the process-wide GRE service. It owns the learner, the nft
// applier, and the reconcile entry points used by the job and Xray config.
func Default() *GreService {
	defaultOnce.Do(func() {
		svc := &GreService{}
		svc.nftService = &nftApplier{svc: svc}
		defaultSvc = svc
	})
	return defaultSvc
}

// Init brings GRE up on panel startup. It is best-effort: a panel running
// without root or without ip_gre logs a warning and keeps serving.
func Init() {
	Default().InitGre()
}

// Reconcile applies the current DB state to the kernel and nftables.
func Reconcile() error {
	svc := Default()
	if err := svc.GenerateAllConfigs(); err != nil {
		return err
	}
	return svc.SetupRouting()
}

// DokodemoConfig is the paired Xray dokodemo-door inbound that receives
// TPROXY-redirected GRE traffic. It returns nil only when the inbound is nil.
func DokodemoConfig(inbound *model.Inbound) *xray.InboundConfig {
	if inbound == nil {
		return nil
	}
	return Default().GetDokodemoConfig(inbound)
}
