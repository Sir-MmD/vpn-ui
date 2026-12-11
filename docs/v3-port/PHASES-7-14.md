# Phases 7–14: protocol data planes and release work

Phases 0–6 delivered the v3.12.0 base, multi-admin/reseller backend, account
model, migration tool, management UI, protocol registry, bundle foundation and
a green `make verify`. The remaining work is split into vertical slices so each
phase can land and be tested independently.

## Status

- Phase 7a: done (accounting contract + GRE address math).
- Phase 7b: done (GRE service, learner, IPsec renderer, ownership).
- Phase 7c: done (Xray dokodemo bridge, reconcile job, nft/TPROXY renderer,
  status API, settings guards).
- Phase 7d: done (GRE inbound form and peer editor; live UI create verified).
- Phase 7e: pending (privileged netns smoke test and GRE traffic accounting).
- Phase 8a: done (OpenVPN settings, self-signed CA/tls-crypt, server config,
  client `.ovpn` generation, external-proxy remotes; tests).
- Phase 8b: done (process supervisor, static client IPs, local auth hook,
  nft/TPROXY renderer, runtime/job, Xray dokodemo bridge, client projection).
- Phase 8c: done (certificate-generation API and OpenVPN inbound form).
- Phase 8d: pending (privileged live daemon/traffic test; dynamic K>=2 leases
  and external-proxy editor).
- Phase 9a: done (OpenConnect settings, self-signed cert, ocserv/radcli config
  generation and occtl control surface; tests).
- Phase 9b: done (local ocpasswd auth, process supervisor, nft/TPROXY, runtime,
  Xray dokodemo bridge, client projection).
- Phase 9c: done (certificate API and OpenConnect inbound form).
- Phase 9d: pending (privileged live daemon/traffic test, per-user IP pinning
  and RADIUS accounting).
- Phase 9e: done (SSTP accel-ppp core: config, TLS cert, local MSCHAPv2
  chap-secrets auth, per-account named ippools, nft/TPROXY and tests).
- Phase 9f: done (SSTP daemon supervision, Xray dokodemo bridge, client
  projection, status/certificate API and inbound form).
- Phase 9g: pending (privileged accel-pppd live test; RADIUS-backed accounting
  and "accept" eviction strategy).
- Phase 10a: done (PPTP: shared pptpd config/options, local chap-secrets auth,
  daemon supervision, nft/TPROXY, Xray bridge, client projection, status and UI).
- Phase 10b: done (L2TP: xl2tpd, local PPP auth through a shared
  chap-secrets writer, libreswan IPsec config/lifecycle, raw-L2TP nft filter,
  Xray bridge, client projection, status and UI).
- Phase 10c: done (shared charon manager; IKEv2 swanctl connections, local
  EAP-MSCHAPv2/PSK/EAP-TLS auth, RSA CA/leaf certificates, pools, nft/TPROXY,
  Xray bridge, client projection, status/certificate API and UI; L2TP and GRE
  now render into the same charon).
- Phase 10d: pending (RADIUS accounting and per-device Framed-IP allocation;
  per-listen L2TP PSKs; eap-tls client-certificate issuance; IKEv2 MTU/MSS clamp).
- Phase 11a: done (SSH: in-process ed25519 gateway, live DB auth, per-account
  User Limit with accept/reject, direct-tcpip through the loopback socks inbound,
  badvpn-udpgw UDP relay, byte accounting, client projection, status and UI).
- Phase 11b: done (AnyTLS/NaiveProxy: ported the core build script, built the
  patched Sir-MmD fork, embedded it in corebundle, and added panel account
  projection, validation, forms and links; both configs validate against the
  real core).
- Phase 11c: subscriptions done (anytls:// and naive+https/quic:// links with
  transport, TLS/REALITY and external-proxy fan-out). Privileged end-to-end
  client traffic tests and signed arm64 release builds remain.
- Phase 13a: done (top-level release build driver for the patched core, geo
  data, daemon bundle and frontend).
- Phase 13b: in progress. Added `scripts/release.sh` (embedded-core/bundle
  x-ui-linux-<arch>.tar.gz + sha256), patched the build scripts to reachable
  sources and static libxcrypt, and built the real daemon bundles. Added an
  embedded-core release workflow and `XUI_REPO`-aware install/update scripts.
  Docker image wiring remains.
- Phase 14a: done (live end-to-end smoke tests: panel-created AnyTLS and
  NaiveProxy inbounds served by the embedded patched core, consumed by a real
  Xray client through SOCKS; panel SSH inbound authenticated, forwarded via
  direct-tcpip through Xray SOCKS, and returned a live HTTP 200).
- Phase 14b: in progress. OpenConnect now authenticates against the panel's
  local SHA-512 ocpasswd and establishes a real DTLS tunnel (`10.4.9.237`),
  live-verified in a privileged container. Fixed along the way: inet-family
  TPROXY syntax (`tproxy ip to`), concurrent bundle extraction, ocserv's
  `user:group:hash` credential format, static libxcrypt, and reachable mirrors
  for the OpenVPN/sstp-client/vpnc-script sources. PPTP is live-verified through
  MSCHAPv2, MPPE-128 and IPCP (client assigned 10.1.8.2, gateway 10.1.9.1).
  SSTP is live-verified end to end (client `ppp0` at 10.5.9.2, peer 10.5.9.1).
  L2TP is live-verified (client `ppp0` 10.0.9.1 ↔ 10.0.9.2). IKEv2 is
  live-verified in PSK mode: IKE_SA established, CHILD_SA installed and virtual
  IP 10.6.9.1 assigned. Basic Phase 14b traffic coverage is complete.
- Phase 12a: done (SSL/ACME core: versioned store, profiles, ledger,
  preflight, acme.sh driver, renew/assign/rollback, panel certs; 211 tests).
- Phase 12b: done (SSL HTTP API, settings tab, bundled acme.sh installer,
  12-hour renewal job, panel/subscription assignment and rollback).
- Phase 12c: pending (inbound-backed certificate consumers and adoption writes
  for Xray file-mode, IKEv2, ocserv and SSTP).

## Phase 7 — Runtime accounting + GRE

- Port `rbridge` (the non-RADIUS accounting adapter contract) into the v3 tree.
- Port the address-pool helpers GRE needs (`computeVpnClientIP`,
  `pppSubnetsOrDefault`, `vpnAccountBlock`, `slotOr`, `wgcEffectiveK`, `log2i`,
  `nextPow2`).
- Port `GreService` / `greLearner` into `internal/vpngre` with explicit
  dependencies instead of vpn-ui's global service layer.
- Add a GRE-only nftables applier (TPROXY, forwarding, counters, disabled
  account drops) rather than porting the whole generic nft service first.
- Wire GRE into 3.x:
  - dokodemo-door bridge in `XrayService.GetXrayConfig`
  - reconcile job on the 3.x cron
  - inbound lifecycle hooks
  - `GET /panel/api/protocols/gre/status`
  - GRE settings form in the custom-protocol UI
- Mark the GRE registry definition `ready: true` only after the e2e smoke test.
- Tests: planner unit tests, address allocation tests, nft renderer tests;
  privileged smoke test for `ip_gre` + TPROXY.

## Phase 8 — OpenVPN

- Port server config generation, client profile/`.ovpn` export, certificate
  handling, management-interface lease tracking and accounting.
- Use `internal/backend`'s bundled OpenVPN + systemd template.
- Inbound + outbound variants, subscriptions and UI.

## Phase 9 — OpenConnect + SSTP

- Port ocserv and accel-ppp config/lifecycle, certificate and auth handling,
  accounting and daemon job.
- Inbound/outbound, subscriptions and UI.

## Phase 10 — L2TP/PPTP + IKEv2

- Port xl2tpd/pppd/libreswan/strongSwan lifecycle, IPsec pairing, RADIUS
  bridge, certificates and accounting.
- Inbound/outbound, subscriptions and UI.

## Phase 11 — SSH + AnyTLS/NaiveProxy

- Port the SSH server, SOCKS/UDP gateway and outbound.
- Rebase `Sir-MmD/Xray-core` to the 3.12.0 Xray version, keep AnyTLS/NaiveProxy,
  drop the TUIC patch, and wire the patched core into `internal/corebundle`.
- Subscriptions and UI.

## Phase 12 — SSL/ACME manager

- Port the file-based certificate store, ACME issuance, Cloudflare/bare-IP
  flows, adoption, renewals, nickname and consumers.
- React SSL manager page and the inbound certificate picker.
- Renewal job and hot reload.

## Phase 13 — Release/install/update pipeline

- Build the React bundle, Go binary, patched Xray and daemon/client assets into
  one release.
- Adapt `install.sh`, `update.sh`, `x-ui.sh`, systemd units and Docker.
- Port the uninstall ownership rules and upgrade path from vpn-ui 1.9.4.

## Phase 14 — Protocol e2e harness + final QA

- Port the vpn-ui protocol harness to the v3 tree.
- Privileged tests for every data plane, plus Xray/node e2e.
- Full `make verify`, migration upgrade test, and the final full PR.

## Commit convention

Each sub-phase is a commit: `phase 7a: ...`, `phase 7b: ...`, and so on. The
`v3-port` branch is pushed after every sub-phase; the full draft PR #90 tracks
the branch.
