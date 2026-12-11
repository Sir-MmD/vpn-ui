package vpnsstp

import (
	"sync"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

var (
	defaultOnce sync.Once
	defaultSvc  *SstpService
)

func Default() *SstpService {
	defaultOnce.Do(func() {
		svc := &SstpService{}
		svc.nftService = &nftApplier{svc: svc}
		defaultSvc = svc
	})
	return defaultSvc
}

func Init() {
	Default().InitSstp()
}

func Reconcile() error {
	svc := Default()
	if err := svc.GenerateAllConfigs(); err != nil {
		return err
	}
	if err := svc.SetupRouting(); err != nil {
		return err
	}
	return svc.RestartServices()
}

func DokodemoConfig(inbound *model.Inbound) *xray.InboundConfig {
	if inbound == nil {
		return nil
	}
	return Default().GetDokodemoConfig(inbound)
}
