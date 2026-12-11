package job

import (
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/ssl"
)

// SslJob renews any managed certificate whose renewal window has opened.
type SslJob struct{}

func NewSslJob() *SslJob { return &SslJob{} }

func (j *SslJob) Run() {
	if err := (&ssl.SSLService{}).RenewAllDue(); err != nil {
		logger.Warning("SSL renewal:", err)
	}
}
