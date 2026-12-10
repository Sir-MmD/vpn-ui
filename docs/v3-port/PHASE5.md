# Phase 5 status: build, release and migration

## Landed

- `internal/backend` and `internal/corebundle` are ported and run at startup.
  A build that carries the embedded assets installs the pinned Xray, geo files,
  daemon bundle and VPN client bundle; a checkout without them is a no-op.
- The vpn-ui 1.9.x SQLite migration is available from the panel binary:
  - `vpn-ui migrate-vpnui -old <db> -new <db> [-dry-run] [-force]`
  - standalone: `make migrate-vpnui` then `./vpnui-migrate ...`
- `make build` builds the React bundle and the Go binary; `make verify` runs the
  3.x PR gate.
- Migration and port docs live under `docs/v3-port/`.

## Still to do before a release

1. Rebase `Sir-MmD/Xray-core` onto the Xray version used by 3.12.0 and embed the
   patched binary through `internal/corebundle`.
2. Adapt `install.sh`, `update.sh`, `x-ui.sh` and the release workflow to the
   vpn-ui release channel and artifact names.
3. Add the daemon/client assets to the build pipeline so a release is
   self-contained.
4. Port the vpn-ui uninstall ownership rules and the core/daemon uninstall
   answers.
5. Docker and systemd unit packaging for the daemon protocols.
6. End-to-end upgrade test: vpn-ui 1.9.4 -> v3 port with a live database.
