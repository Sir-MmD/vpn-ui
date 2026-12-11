package ssl

import (
	"fmt"
	"strings"
)

// Who else on this host is serving the certificate, and what it takes to make
// them serve the new one.
//
// PHASE 12a SCOPE: only the two consumers whose state lives in the settings table
// are wired (the panel and the subscription listener). Both re-read their pair
// per handshake, so they need no action beyond the active-link swap. The
// inbound-backed consumers (Xray file-mode, IKEv2/charon, ocserv, SSTP) belong to
// the protocol packages and are deliberately left for Phase 12b; the constants
// and the reporting shape are kept here so wiring them does not change the API
// this package exposes.

// SSLConsumer is one service configured to serve a certificate path.
type SSLConsumer struct {
	Kind       string `json:"kind"`
	Label      string `json:"label"`
	InboundId  int    `json:"inboundId,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	Disruptive bool   `json:"disruptive"`

	// Action is what applying does, in words, so the UI can show the operator the
	// consequence before they agree to it.
	Action string `json:"action"`
}

const (
	SSLConsumerPanel  = "panel"
	SSLConsumerSub    = "subscription"
	SSLConsumerXray   = "xray"
	SSLConsumerIkev2  = "ikev2"
	SSLConsumerOcserv = "ocserv"
	SSLConsumerSstp   = "sstp"
)

// ListSSLConsumers finds everything configured to serve the given certificate
// path.
//
// Matching is on the EXACT configured path, not on where it resolves to. That is
// the contract: point a consumer at the store's stable active path and it takes
// part in the fan-out. A consumer pointed at a specific version directory is
// deliberately NOT matched, because re-pointing the active link does not change
// what that consumer serves, and telling the operator it did would be a lie.
//
// TODO(phase 12b): add the inbound-backed consumers (Xray, IKEv2, ocserv, SSTP).
// They need the inbound store and protocol restarters, which this package must
// not import without an explicit integration boundary.
func ListSSLConsumers(certPath string) ([]SSLConsumer, error) {
	var out []SSLConsumer

	if p, err := sslReadSetting(sslSettingPanelCertFile); err == nil && samePath(p, certPath) {
		out = append(out, SSLConsumer{
			Kind: SSLConsumerPanel, Label: "Panel HTTPS listener",
			Action: "The panel loads its TLS pair at startup. Pointing a running panel at the swapped certificate needs a panel restart; nothing is restarted automatically.",
		})
	}
	if p, err := sslReadSetting(sslSettingSubCertFile); err == nil && samePath(p, certPath) {
		out = append(out, SSLConsumer{
			Kind: SSLConsumerSub, Label: "Subscription HTTPS listener",
			Action: "The subscription listener loads its TLS pair at startup. Pointing a running listener at the swapped certificate needs a restart; nothing is restarted automatically.",
		})
	}
	return out, nil
}

// SSLFanOutOptions controls how far the fan-out goes.
type SSLFanOutOptions struct {
	// ApplyDisruptive restarts the consumers that can only pick up a new
	// certificate by restarting, disconnecting their users. Default false: a
	// renewal is a background maintenance event and must not silently drop
	// everyone.
	ApplyDisruptive bool `json:"applyDisruptive"`
}

// ApplySSLConsumers reports what each consumer of the given certificate path
// needs in order to serve the new material.
//
// v3's panel and subscription listeners read their pair at startup, so a swapped
// active link is a restart away; that is reported as a warning rather than a
// silent success. Disruptive inbound consumers run only when asked, and when they
// are skipped that is reported as a step rather than passed over in silence: a
// consumer still serving the old certificate is exactly the state that produces
// "the certificate renewed but my VPN still shows the old one".
func ApplySSLConsumers(certPath string, opts SSLFanOutOptions, emit func(ProvisionStep)) {
	consumers, err := ListSSLConsumers(certPath)
	if err != nil {
		emit(ProvisionStep{Name: "consumers", Msg: "Could not list the services using this certificate: " + err.Error()})
		return
	}
	if len(consumers) == 0 {
		emit(ProvisionStep{Name: "consumers", OK: true, Msg: "Nothing on this host is configured to use this certificate path yet."})
		return
	}

	var deferred []string
	for _, c := range consumers {
		switch c.Kind {
		case SSLConsumerPanel, SSLConsumerSub:
			emit(ProvisionStep{Name: c.Label, OK: true, Warn: true, Msg: c.Action})
		default:
			if c.Disruptive && !opts.ApplyDisruptive {
				deferred = append(deferred, c.Label)
				emit(ProvisionStep{Name: c.Label, OK: true, Warn: true, Msg: "Skipped: " + c.Action})
				continue
			}
			// TODO(phase 12b): restart the protocol service through its owning
			// package. Until then, say so instead of pretending it was applied.
			emit(ProvisionStep{
				Name: c.Label, OK: true, Warn: true,
				Msg: "Not applied: the consumer fan-out for this protocol is not wired in this build yet.",
			})
		}
	}
	if len(deferred) > 0 {
		emit(ProvisionStep{Name: "not applied", OK: true, Warn: true, Msg: fmt.Sprintf(
			"%s still serve the PREVIOUS certificate and will keep doing so until they next restart. Re-run with \"apply to services that drop connections\" when a disconnection is acceptable.",
			strings.Join(deferred, ", "))})
	}
}
