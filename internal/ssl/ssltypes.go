package ssl

// ProvisionStep is one action taken by an issuance or fan-out, for reporting to
// the UI/CLI. It mirrors the ProvisionStep the setup console already renders, but
// is declared here rather than imported from internal/web/service: that package
// will eventually consume this one, and importing it back would be a cycle.
type ProvisionStep struct {
	Name string `json:"name"`
	OK   bool   `json:"ok"`
	Warn bool   `json:"warn,omitempty"`
	Msg  string `json:"msg"`
	Log  string `json:"log,omitempty"`
}
