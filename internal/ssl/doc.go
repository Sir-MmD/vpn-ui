// Package ssl is the certificate and ACME core of the panel.
//
// It is deliberately self-contained: it does not import internal/web/service and
// does not depend on the HTTP or React layers. Everything it needs from the panel
// is either a settings row read directly from the database (webCertFile,
// webKeyFile, subCertFile, subKeyFile) or an injected function.
//
// # What is here (Phase 12a)
//
//   - SSLStore: an immutable, versioned certificate store with an atomically
//     swapped active symlink. Staging validates the pair and Activate revalidates
//     it, so the active path never resolves to a mismatched or staging
//     certificate.
//   - Profiles: the default managed store plus named sibling stores, with
//     nickname and auto-renew markers kept beside each store.
//   - The issuance ledger: Let's Encrypt's exact-set budget and the local failure
//     cooldown/backoff, persisted next to the ACME home.
//   - Local preflight checks: identifier shape, reachability, port 80, webroot
//     writability/serving, clock sanity, and the budget/cooldown gates.
//   - A validation-method suggester, the acme.sh argument builder, the issuance
//     lock, and a driver whose command runner is injectable.
//   - Panel self-signed certificate generation.
//
// # What is intentionally not here (Phase 12b)
//
//   - HTTP handlers, request/response wiring and the React UI.
//   - Inbound-backed consumer fan-out (Xray, IKEv2/charon, ocserv, SSTP). The
//     panel and subscription listeners are wired because they are settings-only;
//     ListSSLConsumers and ApplySSLConsumers document the remaining seam.
//   - Adoption writes (AdoptCertificate, SyncLegacyCertificates). Detection is
//     ported so Status can report adoptable certificates; taking one over and
//     copying acme.sh state belongs with the assignment UI.
//   - Shipping/extracting the acme.sh bundle and registering the panel's renewal
//     job. SSLInstallAcmeScript is the named integration point for the former.
//
// The ACME driver still performs real command execution; tests inject
// sslRunFunc and never need network access or root.
package ssl
