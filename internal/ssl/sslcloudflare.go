package ssl

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// The Cloudflare API helper backing the DNS-01 path. Only token verification is
// ported: it runs BEFORE acme.sh, turning a bad token into a local error instead
// of a DNS failure several minutes into issuance. Zone listing belongs to the
// HTTP handler and is not part of this package.

// Fixed host: these requests carry the operator's API token in an Authorization
// header, so the destination must never be caller-controlled. A var only so the
// tests could aim it at a local server, if one is ever added.
var sslCloudflareAPI = "https://api.cloudflare.com/client/v4"

var sslCloudflareHTTPClient = &http.Client{Timeout: 20 * time.Second}

// sslMaxResponseSize caps how much of an API response is read. The real payloads
// are a few kilobytes.
const sslMaxResponseSize = 1 << 20

type sslCloudflareEnvelope struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result json.RawMessage `json:"result"`
}

// firstError renders the API's own complaint, which is far more useful than a
// status code ("Invalid API Token", "Actor is not authorized to perform this
// action"). Falls back to the HTTP status when Cloudflare sent no error body.
func (e *sslCloudflareEnvelope) firstError(status string) string {
	for _, apiErr := range e.Errors {
		if msg := strings.TrimSpace(apiErr.Message); msg != "" {
			return msg
		}
	}
	return "HTTP " + status
}

// sslCloudflareGet performs an authenticated GET against path (relative to the
// API root) and returns the decoded envelope.
func sslCloudflareGet(token, path string) (*sslCloudflareEnvelope, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, sslCloudflareAPI+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := sslCloudflareHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach the Cloudflare API: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, sslMaxResponseSize))
	if err != nil {
		return nil, fmt.Errorf("reading the Cloudflare API response: %w", err)
	}

	var env sslCloudflareEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("Cloudflare API returned HTTP %s with an unreadable body", resp.Status)
	}
	if !env.Success {
		return &env, fmt.Errorf("%s", env.firstError(resp.Status))
	}
	return &env, nil
}

// VerifyCloudflareToken checks an API token against Cloudflare's own verify
// endpoint and returns its status ("active"). An expired, revoked or mistyped
// token fails here rather than several minutes later inside acme.sh, where the
// failure reads as a DNS problem.
func VerifyCloudflareToken(token string) (string, error) {
	if strings.TrimSpace(token) == "" {
		return "", fmt.Errorf("no API token given")
	}
	env, err := sslCloudflareGet(token, "/user/tokens/verify")
	if err != nil {
		return "", err
	}
	var result struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(env.Result, &result); err != nil {
		return "", fmt.Errorf("unexpected verify response from Cloudflare: %w", err)
	}
	if result.Status != "" && result.Status != "active" {
		return result.Status, fmt.Errorf("the token is %s", result.Status)
	}
	return result.Status, nil
}
