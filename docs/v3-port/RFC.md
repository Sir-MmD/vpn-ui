# RFC: Port vpn-ui to 3x-ui v3

Status: Draft for discussion
Author: zeotrix
Target: `Sir-MmD/vpn-ui`
Base: 3x-ui `v3.12.0`

## Summary

vpn-ui is an enhanced fork of 3x-ui 2.9.3. 3x-ui has since moved to a new
architecture (v3.0.0, May 2026) and is now at v3.12.0. This RFC proposes a
full port of vpn-ui's features onto 3.12.0 rather than a merge into the 2.9.3
tree, because v3 is a rewrite-scale change:

- Go module path changed from `github.com/mhsanaei/3x-ui/v2` to `.../v3`.
- Backend packages moved from the repository root (`web/`, `xray/`,
  `database/`) into `internal/`.
- The server-rendered Go-template UI was replaced by a React 19 + Ant Design 6
  frontend under `frontend/`.
- Translations moved from TOML to JSON.
- A dry-run of `git merge v3.12.0` into vpn-ui main produces 1,018 conflicted
  paths.

The proposed result is a new major version of vpn-ui: a 3.x-based panel with
vpn-ui's extra protocols and business features, using 3.x's React UI and
native protocols where they overlap.

## Current state

### vpn-ui (1.9.4)

- Based on 3x-ui 2.9.3 (last 2.x is 2.9.4).
- Custom delta since 2.9.3: ~526 files and ~188k inserted lines
  (323 Go files), including:
  - daemon protocols: OpenVPN, OpenConnect, SSTP, L2TP/IPsec, PPTP, IKEv2,
    SSH, GRE
  - AnyTLS and NaiveProxy via a patched `Sir-MmD/Xray-core`
  - multi-admin with per-inbound access
  - reseller accounts with metered balances
  - per-account speed/device/IP limits, freeze, slots
  - SSL/ACME manager (file-based store), bare-IP certificates
  - bundled daemons (`backend/`) and pinned Xray/geo files (`corebundle/`)
  - protocol test harness under `test_unit/`
- SQLite only. Admin passwords are bcrypt; 3.x uses the same bcrypt
  implementation, so password hashes can be preserved.

### 3x-ui (3.12.0)

- Go 1.27.4, React 19 + Ant Design 6 + Vite 8, npm >= 11, Node >= 26.
- SQLite and PostgreSQL.
- Native protocols: VLESS, VMess, Trojan, Shadowsocks, Hysteria, WireGuard,
  AmneziaWG, TUIC v5, MTProto, MASQUE, HTTP, Mixed, Tunnel/TUN.
- First-class cross-inbound client identity (`ClientRecord` + `ClientInbound`),
  HWID and IP limits, traffic stats, subscriptions, multi-node support.
- No multi-admin/permissions, reseller, per-account speed limits, SSL/ACME
  manager, or daemon-based VPN protocols.
- No AnyTLS or NaiveProxy inbound support; upstream Xray has no such proxies.

## Feature matrix

| Feature | vpn-ui 1.9.4 | 3.x 3.12.0 | Port action |
|---|---|---|---|
| VLESS/VMess/Trojan/SS/Hysteria | yes | yes | keep 3.x |
| WireGuard | custom `wg-c` + Xray WG | native | use 3.x native + port enhancements |
| AmneziaWG | yes | native | use 3.x native |
| TUIC v5 | patched Xray | native | use 3.x native |
| MTProto | telemt | native | use 3.x native + port external-proxy/device-limit features |
| MASQUE | no | native | keep 3.x |
| OpenVPN/L2TP/PPTP/SSTP/IKEv2/OpenConnect/SSH/GRE | yes | no | port |
| AnyTLS/NaiveProxy | patched Xray | no | port with updated Xray fork |
| Multi-admin + per-inbound access | yes | no | port |
| Reseller balance | yes | no | port |
| Per-account speed limit | yes | no | port |
| Device limit / HWID | yes (per protocol) | yes | merge models |
| Account slots / freeze / bulk ops | yes | partial | port |
| SSL/ACME manager | yes | no (file paths only) | port |
| Multi-node | no | yes | keep 3.x |
| Postgres | no | yes | keep 3.x |
| Server-rendered UI | yes | no | replace with React |

## Architecture

### Base and branch

- New branch `v3-port` from `v3.12.0`.
- `main` (vpn-ui 1.9.4) is not merged; the port is a new major version.
- The old UI and old service layer are not carried forward; features are
  reimplemented against 3.x extension points.

### Backend

- New custom protocols live in `internal/web/service` and
  `internal/database/model`, following 3.x conventions.
- Daemon management moves from vpn-ui's global `web/service` package into a
  dedicated package (for example `internal/vpndaemon`) with explicit
  dependencies, then is wired into 3.x's inbound lifecycle.
- The protocol extension surface:
  - inbound settings model and validation
  - inbound create/update/delete/enable hooks
  - client apply/remove/traffic/online hooks
  - link and subscription hooks
  - frontend form/schema registry
- 3.x protocol switches remain the source of truth; a small registry maps
  custom protocols to their handlers to avoid duplicating dispatch logic.

### Data model

- Extend `model.User` with `Nickname`, `IsSuperAdmin`, `Permissions`,
  `IsReseller`, `Enable`, and per-user TOTP.
- Add `InboundAccess`, `ResellerProfile`, `ResellerClient`.
- Reuse 3.x `ClientRecord` + `ClientInbound` as the account/membership base.
  Add vpn-ui fields: VPN username, Naive username, per-field credentials,
  speed limits, user-limit override, freeze state, slot.
- Keep 3.x tables and migration machinery; custom tables are additive.

### Database migration

A one-shot migration tool reads a vpn-ui 1.9.4 SQLite database and writes the
new schema:

1. Back up the source database (including WAL/SHM sidecars).
2. Map users/admins/resellers; copy bcrypt hashes unchanged.
3. Map inbounds and settings; keep tags/ports/protocols.
4. Map accounts and memberships to `ClientRecord` / `ClientInbound`.
5. Map traffic counters and subscription IDs.
6. Verify row counts, email uniqueness, membership counts, and login.
7. Support `--dry-run` and be idempotent.

Open question: whether to keep the old table names as a compatibility view for
one release, or require an explicit migration command.

### Frontend

- Use the 3.x React app.
- Add protocol forms through `frontend/src/pages/inbounds/form/protocols` and
  schemas through `frontend/src/schemas/protocols`.
- Add pages/routes for admins, resellers, SSL manager, core provisioning.
- Reuse 3.x client pages for the account/membership model; add vpn credential
  fields and limit controls.
- Translations: JSON, one file per locale.

### Xray fork

AnyTLS and NaiveProxy are not in upstream Xray. The port requires:

- Rebase `Sir-MmD/Xray-core` onto the Xray version used by 3.12.0
  (v26.11.9).
- Keep AnyTLS/NaiveProxy patches; drop the TUIC patch (3.x has a native TUIC
  server).
- Publish multi-arch binaries and embed them through the vpn-ui core bundle.
- Track upstream Xray releases used by 3.x.

### Build and release

- 3.x builds the frontend first, then embeds `internal/web/dist`.
- vpn-ui additionally embeds the patched Xray binary and daemon bundles.
- Adapt the release workflow, installer, updater, uninstaller, Dockerfile, and
  systemd units.
- Keep the 3.x version pinned; define a rebase cadence for upstream releases.

## Phases

0. RFC + baseline (this branch).
1. Schema, auth, accounts, migration.
2. Protocol framework, backend, SSL manager; GRE vertical slice.
3. Daemon protocols: GRE, OpenVPN, OpenConnect, SSTP, L2TP/PPTP, IKEv2, SSH.
4. Business parity: admins, resellers, limits, bulk ops, SSL UI, backups.
5. Build/release/migration.
6. QA, harness, upstream PR.

## Testing

- Unit tests for models, permissions, reseller accounting, migration.
- Migration fixture from a real v1.9.4 database.
- Protocol tests in a privileged environment (network namespaces, real
  daemons).
- Xray e2e and multi-node e2e from 3.x.
- Frontend tests, typecheck, lint.
- Race detector and security review.

## Risks

- Upstream may prefer to stay on 2.9.3; the RFC is the decision point.
- The React UI rewrite is the largest single effort.
- The Xray fork update can conflict with newer Xray APIs.
- Migration data loss; backups and verification are mandatory.
- 3.x moves monthly; a long-lived branch will need rebases.
- Daemon e2e tests need root and host networking.

## Alternatives considered

1. Merge v3.12.0 into the 2.9.3 tree: rejected; 1,018 conflicts and two
   incompatible architectures.
2. Keep vpn-ui's UI and port only the backend: rejected; maintains two UI
   paradigms and still requires a full API rewrite.
3. Stay on 2.9.3/2.9.4 and backport fixes: rejected as the long-term goal;
   useful only as a stopgap.

## PR strategy

- Open this RFC as a discussion issue and a doc-only draft PR.
- Build the port on `v3-port` in the fork.
- If the maintainer agrees, target per-workstream PRs at an upstream `v3`
  branch; otherwise submit one final PR with a commit-by-commit guide.
- GitHub's diff UI truncates at 300 files, so a single giant PR is not a
  review strategy.

## Open questions

1. Does the maintainer want this port at all, and under which branch/PR
   strategy?
2. Should the old vpn-ui UI be preserved for a transition release?
3. Should AnyTLS/NaiveProxy ship in the first port release, or follow later?
4. Which protocols are highest priority for the first release?
5. Is PostgreSQL support required for migrated installations, or is SQLite
   migration sufficient initially?
