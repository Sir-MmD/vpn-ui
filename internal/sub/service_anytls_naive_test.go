package sub

import (
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestGenAnytlsLink(t *testing.T) {
	in := &model.Inbound{
		Protocol: model.AnyTLS, Port: 443, Listen: "203.0.113.5",
		Settings:       `{"clients":[{"email":"a@example.com","password":"p@ss"}]}`,
		StreamSettings: `{"network":"tcp","security":"tls","tlsSettings":{"serverName":"n.example.com"}}`,
	}
	got := (&SubService{}).genAnytlsLink(in, "a@example.com")
	if !strings.HasPrefix(got, "anytls://p%40ss@203.0.113.5:443") {
		t.Fatalf("link = %q", got)
	}
	if !strings.Contains(got, "sni=n.example.com") {
		t.Fatalf("TLS params missing: %q", got)
	}
}

func TestGenNaiveLinkUsernameFallback(t *testing.T) {
	in := &model.Inbound{
		Protocol: model.Naive, Port: 443, Listen: "203.0.113.6",
		Settings:       `{"network":"tcp","clients":[{"email":"a@example.com","password":"pw"}]}`,
		StreamSettings: `{"network":"tcp","security":"tls","tlsSettings":{"serverName":"n.example.com"}}`,
	}
	got := (&SubService{}).genNaiveLink(in, "a@example.com")
	if !strings.HasPrefix(got, "naive+https://a%40example.com:pw@203.0.113.6:443") {
		t.Fatalf("link = %q", got)
	}
}

func TestGenNaiveLinkExplicitUsernameAndQUIC(t *testing.T) {
	in := &model.Inbound{
		Protocol: model.Naive, Port: 443, Listen: "203.0.113.7",
		Settings:       `{"network":"udp","clients":[{"email":"a@example.com","naiveUsername":"ivy","password":"pw"}]}`,
		StreamSettings: `{"network":"tcp","security":"tls"}`,
	}
	got := (&SubService{}).genNaiveLink(in, "a@example.com")
	if !strings.HasPrefix(got, "naive+quic://ivy:pw@203.0.113.7:443") {
		t.Fatalf("link = %q", got)
	}
}
