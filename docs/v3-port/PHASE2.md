# Phase 2: protocol framework and bundle foundation

## What landed

- `internal/vpnproto`: the custom-protocol registry. It describes each
  vpn-ui protocol (slug, display name, default port, inbound/outbound support,
  backend kind, root requirement, readiness, settings validator). The registry
  is exposed at:
  - `GET /panel/api/protocols`
  - `GET /panel/api/protocols/:slug`
- `model.Protocol` now carries the custom slugs (`openvpn`, `openconnect`,
  `sstp`, `l2tp`, `pptp`, `ikev2`, `wg-c`, `awg`, `gre`, `ssh`, `anytls`,
  `naive`) and the inbound validation tag accepts them.
- `internal/backend`: vpn-ui's daemon/client bundle extractor, ported to the v3
  module path. It is the self-contained foundation for the daemon protocols.
- `internal/corebundle`: the pinned Xray + geo file extractor, ported to v3.
- Startup now installs embedded Xray, geo files, daemons and clients when a
  build carries them. A checkout without the assets is a no-op, so ordinary
  development and 3.x-native deployments are unaffected.

## Readiness

All custom definitions are intentionally `ready: false`. The registry reserves
slugs and validates settings; the data planes land per protocol in Phase 3.

| Protocol | Backend | Inbound | Outbound |
|---|---|---|---|
| OpenVPN | daemon | planned | planned |
| OpenConnect | daemon | planned | planned |
| SSTP | daemon | planned | planned |
| L2TP/IPsec | daemon | planned | planned |
| PPTP | daemon | planned | planned |
| IKEv2 | daemon | planned | planned |
| SSH | daemon | planned | planned |
| GRE | kernel | planned | planned |
| AnyTLS | patched Xray | planned | planned |
| NaiveProxy | patched Xray | planned | planned |

## Adding a protocol handler

1. Add the settings model/JSON shape for the inbound.
2. Extend the registry definition's `ValidateSettings` and flip `Ready` when the
   handler is wired end to end.
3. Add the inbound lifecycle hooks (create/update/delete/enable).
4. Add the client apply/remove and traffic/online hooks.
5. Add the link/subscription output.
6. Add the React form and schemas.
7. Add unit tests plus a privileged e2e test with the real daemon.

## Remaining before GRE is end-to-end

- Port `gre.go` / `greipsec.go` / `vpnout_gre.go` from vpn-ui.
- Replace vpn-ui's `Account`/`AccountInbound` access with 3.x
  `ClientRecord`/`ClientInbound`.
- Add the netlink reconcile job, settings model, API controller and React form.
- Add a privileged test harness for `ip_gre` and IPsec.
- Wire GRE into the inbound switch and subscription output.
