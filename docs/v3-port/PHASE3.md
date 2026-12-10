# Phase 3 status: protocol data planes

## Landed in Phase 3a

- `vpnproto.Validate` parses and validates a custom protocol's settings JSON.
- `POST /panel/api/protocols/:slug/validate` lets the inbound form validate
  settings before a save. It accepts either the settings object or
  `{"settings": {...}}`.
- `AddInbound` refuses to create a custom inbound until its definition is
  `ready`. This prevents a row that Xray will skip from looking live.
- `UpdateInbound` validates custom settings but still allows editing migrated
  rows.
- `XrayService.GetXrayConfig` skips every custom protocol. A migrated vpn-ui
  database therefore keeps starting Xray while the data planes are ported.

## Not landed yet

Every custom definition is still `ready: false`. The following must be ported
per protocol:

1. settings shape and defaults
2. daemon/kernel lifecycle (backend bundle, systemd, netlink)
3. inbound create/update/delete/enable hooks
4. client apply/remove and traffic/online accounting
5. link and subscription output
6. API and React form
7. privileged e2e tests

## Suggested order

GRE is first because it is daemon-less and validates the kernel handler path,
but it is not small: vpn-ui's GRE implementation is `gre.go` (1.8k lines),
`greipsec.go`, `grelearn.go` and `vpnout_gre.go`, and it uses the vpn-ui
Account/AccountInbound model. The port must translate those to 3.x
`ClientRecord`/`ClientInbound` and reuse the new netlink handler abstraction.

OpenVPN follows. The remaining daemon protocols share the `internal/backend`
bundle extractor and systemd-unit helpers already ported in Phase 2.
