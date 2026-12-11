package vpnpptp

import (
	"sync"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

var (
	defaultOnce sync.Once
	defaultSvc  *PptpService
)

func Default() *PptpService {
	defaultOnce.Do(func() {
		svc := &PptpService{}
		svc.nftService = &nftApplier{svc: svc}
		defaultSvc = svc
	})
	return defaultSvc
}

func Init() {
	Default().InitPptp()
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
