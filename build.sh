#!/usr/bin/env bash
#
# build.sh — build a self-contained vpn-ui (3x-ui v3) binary with the patched
# Xray core, geo data and VPN daemon bundle embedded via go:embed.
#
#   ./build.sh                 full build for this host's GOARCH
#   ./build.sh --quick         reuse the cached core/geo/bundle, compile Go only
#   ./build.sh --arch arm64    cross-build (needs CC for cgo/sqlite)
#   ./build.sh --geo-lean      embed only geoip.dat + geosite.dat
#
# The Xray core is built from Sir-MmD/Xray-core (AnyTLS, NaiveProxy, TUIC v5,
# Shadowsocks per-user method). The daemon bundle is built in Docker/Alpine and
# cached under internal/backend/bin.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT"

usage() {
    cat <<'EOF'
vpn-ui build: compiles build/out/vpn-ui-<arch>.

Usage: ./build.sh [options]

Skip work:
  -q, --quick             reuse the cached core, geo files and daemon bundle
      --skip-core         reuse the cached Xray core AND geo files
      --skip-bundle       reuse the VPN daemon bundle even when stale

Force work:
      --latest            move the Xray fork checkout to its branch tip
      --force-core        rebuild the Xray core
      --force-geo         re-download geo files
      --force-bundle      rebuild the daemon bundle (needs Docker)
  -f, --force             all three force flags

Other:
      --geo-lean          embed only the base geo pair; country files download on demand
      --geo-only          refresh geo files without rebuilding the core
  -a, --arch GOARCH       target architecture (default: go env GOARCH)
  -n, --dry-run           print the plan without building
  -h, --help              this message

Environment: SKIP_CORE, CORE_FORCE, GEO_FORCE, GEO_LEAN, GEO_ONLY,
XRAY_SRC, XRAY_REPO, XRAY_REF, CC, DOCKER_NET.
EOF
}

die() { printf 'build.sh: %s\n' "$*" >&2; exit 2; }

SKIP_CORE="${SKIP_CORE:-0}"
SKIP_BUNDLE=0
FORCE_BUNDLE=0
DRY_RUN=0
ARCH_FLAG=""

while (( $# )); do
    case "$1" in
        -h|--help)          usage; exit 0 ;;
        -q|--quick)         SKIP_CORE=1 ;;
        --skip-core)        SKIP_CORE=1 ;;
        --skip-bundle)      SKIP_BUNDLE=1 ;;
        --latest)           XRAY_LATEST=1 ;;
        --force-core)       export CORE_FORCE=1 ;;
        --force-geo)        export GEO_FORCE=1 ;;
        --force-bundle)     FORCE_BUNDLE=1 ;;
        -f|--force)         export CORE_FORCE=1 GEO_FORCE=1; FORCE_BUNDLE=1 ;;
        --geo-lean)         export GEO_LEAN=1 ;;
        --geo-only)         export GEO_ONLY=1 ;;
        -a|--arch)          [[ $# -ge 2 ]] || die "--arch needs a GOARCH"; ARCH_FLAG="$2"; shift ;;
        --arch=*)           ARCH_FLAG="${1#*=}"; [[ -n "$ARCH_FLAG" ]] || die "--arch= needs a GOARCH" ;;
        -n|--dry-run)       DRY_RUN=1 ;;
        -*)                 die "unknown option '$1'" ;;
        *)                  die "unexpected argument '$1'" ;;
    esac
    shift
done

command -v go >/dev/null 2>&1 || die "no 'go' in PATH"
HOST_ARCH="$(go env GOARCH)"
ARCH="${ARCH_FLAG:-$HOST_ARCH}"
if [[ "$ARCH" != "$HOST_ARCH" && -z "${CC:-}" ]]; then
    die "cross-building for '$ARCH' on '$HOST_ARCH' needs CC, e.g. CC=aarch64-linux-gnu-gcc"
fi

source "$REPO_ROOT/build/lib/log.sh" 2>/dev/null || {
    step(){ echo "==> $*"; }; ok(){ echo "  - $*"; }; info(){ echo "  $*"; }
    warn(){ echo "  ! $*" >&2; }; err(){ echo "  x $*" >&2; }; hr(){ :; }
}

do_run() {
    if (( DRY_RUN )); then info "would run: $*"; return 0; fi
    "$@"
}

BUNDLE_ARTIFACTS=(
    libreswan-bundle.tgz
    accel-ppp-bundle.tgz
    strongswan-bundle.tgz
    pppd-bundle.tgz
    pptp
    openconnect
    vpnc-script
    sstpc-bundle.tgz
    sstp-pppd-plugin.so
    openvpn
    xl2tpd
    pptpd
    pptpctrl
    telemt
)

hr
step "vpn-ui build (${ARCH})"
hr

if [[ "${XRAY_LATEST:-0}" == "1" && -d /tmp/opencode/Xray-fork/.git ]]; then
    step "updating the Xray fork checkout"
    do_run git -C /tmp/opencode/Xray-fork fetch --depth 1 origin
    do_run git -C /tmp/opencode/Xray-fork checkout -q FETCH_HEAD
fi

if [[ "$SKIP_CORE" != "1" ]]; then
    step "Xray core + geo files"
    do_run bash build/core/build.sh "$ARCH"
else
    ok "Xray core + geo files: reusing cached copies"
fi

bundle_stale=0
if (( FORCE_BUNDLE )); then
    bundle_stale=1
elif ! compgen -G "internal/backend/bin/$ARCH/*" > /dev/null 2>&1; then
    bundle_stale=1
else
    for a in "${BUNDLE_ARTIFACTS[@]}"; do
        [[ -f "internal/backend/bin/$ARCH/$a" ]] || { bundle_stale=1; info "bundle artifact missing: $a"; }
    done
fi

if (( SKIP_BUNDLE )); then
    if (( bundle_stale )); then
        warn "--skip-bundle: the daemon bundle is stale or incomplete; this binary may be missing a protocol"
    else
        ok "VPN daemon bundle already present, skipping"
    fi
elif (( bundle_stale )); then
    step "VPN daemon bundle"
    do_run bash build/backend/build.sh "$ARCH"
else
    ok "VPN daemon bundle already present, skipping"
fi

OUT_DIR="$REPO_ROOT/build/out"
OUT_BIN="$OUT_DIR/vpn-ui-$ARCH"
step "compiling vpn-ui + frontend"
if (( DRY_RUN )); then
    info "would run: (cd frontend && npm run build)"
    info "would run: CGO_ENABLED=1 GOARCH=$ARCH go build -o $OUT_BIN main.go"
    hr
    ok "dry run: nothing was built"
    exit 0
fi
if [[ ! -f frontend/package.json ]]; then
    die "frontend/package.json missing"
fi
if [[ ! -d frontend/node_modules ]]; then
    do_run npm --prefix frontend ci
fi
do_run npm --prefix frontend run build
mkdir -p "$OUT_DIR"
CGO_ENABLED=1 GOARCH="$ARCH" go build -ldflags "-w -s" -o "$OUT_BIN" main.go

hr
ok "done: $(ls -lh "$OUT_BIN" | awk '{print $5}') -> build/out/vpn-ui-${ARCH}"
info "run it: ./build/out/vpn-ui-${ARCH}"
hr
