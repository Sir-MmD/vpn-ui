# Migrating a vpn-ui 1.9.x database to the v3 port

The v3 port keeps the 3x-ui v3 schema and adds vpn-ui's multi-admin, reseller
and account columns. A one-shot migration tool moves a vpn-ui 1.9.x SQLite
database into the new schema.

The migration is available both as a standalone command and from the panel
binary:

```bash
./vpn-ui migrate-vpnui -old /etc/x-ui/x-ui.db -new /var/lib/vpn-ui/x-ui.db -dry-run
./vpn-ui migrate-vpnui -old /etc/x-ui/x-ui.db -new /var/lib/vpn-ui/x-ui.db
```

## Build the standalone tool

```bash
go build -o vpnui-migrate ./cmd/vpnui-migrate
```

## Dry run

Always inspect the source counts first:

```bash
./vpnui-migrate -old /etc/x-ui/x-ui.db -new /var/lib/vpn-ui/x-ui.db -dry-run
```

This reads the old database read-only and does not create the destination.

## Migrate

```bash
./vpnui-migrate -old /etc/x-ui/x-ui.db -new /var/lib/vpn-ui/x-ui.db
```

The destination must not exist unless `-force` is passed. The migration is
insert-only and idempotent, so a failed run can be repeated with `-force`.

Stop the panel before migrating. Back up the source database and its WAL/SHM
sidecars first.

## What is migrated

- users: usernames, bcrypt password hashes, super-admin and reseller roles,
  permission masks, per-user TOTP, enable flags
- inbounds: traffic, limits, protocol, settings, stream settings, tag, port
- client_traffics: per-client counters and renewal fields
- accounts + account_inbounds: the vpn-ui account identity and memberships,
  including slots, per-membership flow, enable flags and the verbatim extra JSON
- reseller_profiles + reseller_clients: balances and ownership
- settings: carried over except panelVersion, xrayVersion and dbVersion

If the source has no accounts table (older 2.9.x lineage), client records and
memberships are derived from client_traffics.

## Protocol slugs

vpn-ui slugs are normalized where v3 uses a different name:

- `wg-c` -> `wireguard`
- `awg` -> `amneziawg`
- `hysteria2` -> `hysteria`

The daemon protocols (`openvpn`, `l2tp`, `pptp`, `sstp`, `ikev2`,
`openconnect`, `ssh`, `gre`, `anytls`, `naive`) are preserved so the ported
handlers can adopt them; they are not runnable until their phase lands.

## Verification

The tool reports source rows, destination counts and inserted rows, and fails
if no users or accounts reach the destination. It does not verify every client
link or daemon credential; run the panel's own client list and a login after
the migration.

## Known limitations (Phase 1)

- Device-level tables (WireGuard peers/devices, GRE peers, IP history) are not
  copied yet; they belong to the protocol phases.
- `Release` refunds the full charged amount; consumption-aware refunds land
  with the reseller integration in Phase 4.
- PostgreSQL is not a migration source or target here; migrate SQLite first,
  then use 3x-ui's own SQLite -> PostgreSQL tool if needed.
