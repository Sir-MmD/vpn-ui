#!/usr/bin/env bash
#
# scripts/release.sh — package the embedded-core panel into the tarball the
# installer/updater expect: x-ui-linux-<arch>.tar.gz containing an x-ui/ tree.
#
# Usage:
#   scripts/release.sh [arch] [--skip-core] [--skip-bundle] [--skip-frontend]
#
# Unlike the upstream release workflow, this ships the patched Sir-MmD Xray core
# and the VPN daemon bundles inside the Go binary (go:embed), so the archive has
# no bin/ tree.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

ARCH="${1:-$(go env GOARCH)}"
[[ "$ARCH" == --* ]] && ARCH="$(go env GOARCH)"
shift || true
SKIP_CORE=0
SKIP_BUNDLE=0
SKIP_FRONTEND=0
for arg in "$@"; do
    case "$arg" in
        --skip-core) SKIP_CORE=1 ;;
        --skip-bundle) SKIP_BUNDLE=1 ;;
        --skip-frontend) SKIP_FRONTEND=1 ;;
        *) echo "release.sh: unknown option $arg" >&2; exit 2 ;;
    esac
done

source build/lib/log.sh 2>/dev/null || {
    step(){ echo "==> $*"; }; ok(){ echo "  - $*"; }; info(){ echo "  $*"; }
    warn(){ echo "  ! $*" >&2; }; err(){ echo "  x $*" >&2; }; hr(){ :; }
}

if [[ "$SKIP_CORE" != "1" ]]; then
    step "Xray core + geo ($ARCH)"
    build/core/build.sh "$ARCH"
fi
if [[ "$SKIP_BUNDLE" != "1" ]]; then
    step "VPN daemon bundle ($ARCH)"
    build/backend/build.sh "$ARCH"
fi
if [[ "$SKIP_FRONTEND" != "1" ]]; then
    step "frontend"
    ( cd frontend && npm ci && npm run build )
fi

step "compiling x-ui ($ARCH)"
mkdir -p build/release
BIN="build/release/x-ui-$ARCH"
CGO_ENABLED=1 GOARCH="$ARCH" go build -ldflags "-w -s" -o "$BIN" .

step "packaging"
OUT_ROOT="build/release/x-ui"
rm -rf "$OUT_ROOT"
mkdir -p "$OUT_ROOT"
cp "$BIN" "$OUT_ROOT/x-ui"
cp x-ui.sh "$OUT_ROOT/x-ui.sh"
for unit in x-ui.service.debian x-ui.service.arch x-ui.service.rhel; do
    [[ -f "$unit" ]] && cp "$unit" "$OUT_ROOT/"
done
tar -C build/release -czf "build/release/x-ui-linux-$ARCH.tar.gz" x-ui
sha256sum "build/release/x-ui-linux-$ARCH.tar.gz" > "build/release/x-ui-linux-$ARCH.tar.gz.sha256"
ls -lh "build/release/x-ui-linux-$ARCH.tar.gz" "build/release/x-ui-linux-$ARCH.tar.gz.sha256"
ok "release artifact ready"
