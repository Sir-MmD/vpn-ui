# vpn-ui v3 port plan

## Goal

Port vpn-ui's custom features onto 3x-ui **v3.12.0**, keeping the 3.x React
frontend and internal/ backend architecture, and deliver the work on a
long-lived branch for review and an eventual upstream PR to `Sir-MmD/vpn-ui`.

## Decisions (agreed)

- Base: 3x-ui `v3.12.0` (latest as of 2026-11-29), not a merge into 2.9.3.
- Frontend: 3.x React 19 + Ant Design 6 + Vite 8. Port vpn-ui pages/forms there.
- Overlap: reuse 3.x native WireGuard, AmneziaWG, TUIC, MTProto, MASQUE.
  Port only vpn-ui enhancements (external proxy, per-device configs, etc.).
- AnyTLS / NaiveProxy: keep the patched `Sir-MmD/Xray-core`; rebase it onto the
  Xray version used by 3.12.0 and reapply the AnyTLS/NaiveProxy patches.
- Upstream first: RFC + doc-only draft PR before the large implementation PR.

## Why this is not a merge

- 3.x moved every backend package into `internal/` and replaced the
  server-rendered UI with a React app.
- Module path changed from `github.com/mhsanaei/3x-ui/v2` to `.../v3`.
- Dry-run merge of v3.12.0 into vpn-ui main: 1,018 conflicted paths.
- vpn-ui custom delta since 2.9.3: ~526 files, ~188k inserted lines
  (323 Go files), including `awgsrc/`, `backend/`, `corebundle/`, `cmd/`, and
  protocol managers.

## Branches / worktrees

- `v3-port` (implementation): worktree `../vpn-ui-v3`, based on tag `v3.12.0`.
- `rfc/v3-port`: based on vpn-ui `main`, adds only `docs/v3-port-rfc.md` for the
  doc-only draft PR to Sir-MmD/vpn-ui.
- `main` remains untouched until the port is reviewed and explicitly approved.

## Phase 0 - RFC + baseline

Tasks:
1. Fetch 3x-ui v3.12.0 and create the `v3-port` worktree.
2. Toolchain: Go 1.27.4, Node >= 26, npm >= 11. Build baseline.
3. Run `make dist-stub`, Go build, and a focused test subset.
4. Write `docs/v3-port-rfc.md` with:
   - feature matrix vpn-ui vs 3.x
   - schema mapping and DB migration design
   - protocol extension framework
   - Xray fork workstream
   - build/release changes
   - phase plan, risks, effort
5. Create `rfc/v3-port` branch on vpn-ui main with the RFC; push it and open a
   draft PR to `Sir-MmD/vpn-ui` after Phase 1 has a working slice.

Gate: baseline builds; RFC committed; branch names and remotes documented.

## Phase 1 - Schema, auth, accounts, migration

Tasks:
1. Extend `model.User` with multi-admin fields:
   nickname, is_super_admin, permissions bitmask, is_reseller, enable,
   per-user TOTP.
2. Add `InboundAccess`, `ResellerProfile`, `ResellerClient` models.
3. Extend the 3.x client/account model with vpn-ui fields:
   VPN username, Naive username, credentials, speed limits, user-limit
   override, freeze/enable, account memberships, slots.
4. Implement admin/reseller services and permission middleware.
5. Implement the v1.9.4 -> v3 migration tool:
   - backup source SQLite
   - preserve bcrypt password hashes (verified compatible)
   - map users/admins/resellers, inbounds, accounts, memberships, traffic
   - dry-run, verification counts, idempotent
6. Tests: model, permissions, reseller balance, migration fixture.

Gate: a real vpn-ui v1.9.4 SQLite DB migrates; login, inbounds, clients and
links remain intact; tests pass.

## Phase 2 - Protocol framework + backend

Tasks:
1. Define the protocol extension surface in 3.x:
   - inbound lifecycle (create/update/delete/enable)
   - client apply/remove/traffic/online hooks
   - link/subscription hooks
   - frontend form/registry hooks
2. Port `backend/` (bundled daemons, provisioning, systemd unit handling,
   ownership, uninstall) adapted to 3.x globals/services.
3. Port `corebundle` (patched Xray + geo files) and control/procmgr.
4. Port the SSL/ACME manager (file-based store) and connect it to 3.x TLS
   settings and certificate reload.
5. Add job-scheduler integration for protocol health/lease/SSL jobs.
6. Vertical slice: GRE inbound + outbound end-to-end (smallest protocol).

Gate: GRE works end-to-end through API and UI; framework documented.

## Phase 3 - Daemon protocols

Order and scope:
1. GRE (site-to-site, optional IPsec)
2. OpenVPN (certs, profiles, leases, management interface)
3. OpenConnect (ocserv)
4. SSTP (accel-ppp)
5. L2TP/IPsec + PPTP (xl2tpd/pppd, RADIUS)
6. IKEv2 (strongSwan/libreswan)
7. SSH (sshd, SOCKS, udpgw)

For each protocol:
- settings model + validation and defaults
- daemon config generation, lifecycle, ownership
- inbound integration, client apply/remove
- traffic accounting and online status
- outbound variant where vpn-ui has one
- subscription/link output (raw, JSON, Clash, native configs)
- API controller + route
- React form/info/QR/download pages
- unit + integration tests

## Phase 4 - Business parity

- Multi-admin UI, per-inbound access, super-admin/reassign flows.
- Reseller balances, top-ups, limits, bulk operations.
- Freeze, account slots, per-account limits, exports PDF/TXT.
- SSL/ACME UI: issue, renew, bare-IP certs, adopt, nickname, auto-renew.
- Panel/core update, backups, CLI, uninstall flows.
- Telegram/Discord notification integration.

## Phase 5 - Build, release, migration

- Embed patched Xray + daemons in the 3.x release pipeline.
- Adapt install.sh/update.sh/x-ui.sh, systemd units, Docker.
- Migration command and upgrade guide from vpn-ui v1.9.4.
- Pin 3.x releases and define rebase cadence for upstream changes.

## Phase 6 - QA and upstream PR

- Port protocol harness and run privileged e2e tests.
- Go tests, race, frontend tests, lint, security review.
- Final PR: per-workstream PRs against an upstream `v3` branch if the
  maintainer agrees; otherwise one final PR with commit-by-commit review guide.

## Xray fork workstream (parallel)

- Rebase `Sir-MmD/Xray-core` from its current base to Xray v26.11.9.
- Keep AnyTLS and NaiveProxy; drop the TUIC patch (3.x has native TUIC).
- Build multi-arch binaries and integrate with the vpn-ui corebundle.

## Commit plan

- One commit per completed phase (or per coherent sub-step inside a phase).
- Phase commit messages: `phase N: <deliverable>`.
- No merge into `main`; push `v3-port` and `rfc/v3-port` to `origin`.
- Draft PR: doc-only RFC first; implementation PR only after maintainer input.

## Risks

- Upstream may reject a rewrite-scale change; RFC is the mitigation.
- Xray fork rebase may conflict with newer Xray APIs.
- UI rewrite is the largest single effort.
- DB migration data loss: backup + dry-run + verification required.
- 3.x moves monthly; pin v3.12.0 and rebase deliberately.
- Protocol e2e tests need root/network namespaces and real daemons.

## Definition of done (port)

- Fresh install and upgrade from vpn-ui v1.9.4 both work.
- All vpn-ui protocols and business features are available in the React UI.
- Existing accounts, traffic, links and subscriptions survive migration.
- 3.x native protocols remain functional.
- CI, tests, lint and security checks pass.
- Upstream PR(s) opened with a clear review path.
