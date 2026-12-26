#!/usr/bin/env bash
set -euo pipefail

# Builds koi_<version>_amd64.deb with root-owned 0755 /opt/koi/koi-runtime,
# /usr/bin/koi, companion Portal APKs (when present), and systemd user unit.

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

VERSION="${1:-}"
if [[ -z "${VERSION}" ]]; then
  VERSION="$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' Cargo.toml | head -n 1)"
fi
if [[ -z "${VERSION}" ]]; then
  echo "ERROR: Unable to determine version from Cargo.toml" >&2
  exit 1
fi
VERSION="${VERSION#v}"

ARCH="${DEB_ARCH:-amd64}"
RUNTIME_BIN="${REPO_ROOT}/target/release/koi-runtime"
CLI_BIN="${REPO_ROOT}/target/release/koi"
SERVICE_UNIT="${REPO_ROOT}/packaging/systemd/koi-runtime.service"

if [[ ! -f "${RUNTIME_BIN}" || ! -f "${CLI_BIN}" ]]; then
  echo "Building release binaries (koi-runtime, koi)..."
  cargo build --release --locked --bin koi-runtime --bin koi
fi

OUT_DIR="${REPO_ROOT}/target/packages"
mkdir -p "${OUT_DIR}"

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "${STAGE_DIR}"' EXIT

PKG_ROOT="${STAGE_DIR}/koi_${VERSION}_${ARCH}"
mkdir -p \
  "${PKG_ROOT}/DEBIAN" \
  "${PKG_ROOT}/opt/koi" \
  "${PKG_ROOT}/usr/bin" \
  "${PKG_ROOT}/usr/lib/systemd/user"

install -m 0755 "${RUNTIME_BIN}" "${PKG_ROOT}/opt/koi/koi-runtime"
install -m 0755 "${CLI_BIN}" "${PKG_ROOT}/usr/bin/koi"
install -m 0644 "${SERVICE_UNIT}" "${PKG_ROOT}/usr/lib/systemd/user/koi-runtime.service"

for apk_pair in \
  "koi-portal-debug.apk:${REPO_ROOT}/android/koi-portal/app/build/outputs/apk/debug/app-debug.apk" \
  "koi-portal-release.apk:${REPO_ROOT}/android/koi-portal/app/build/outputs/apk/release/app-release.apk" \
  "koi-portal-release.apk:${REPO_ROOT}/android/koi-portal/app/build/outputs/apk/release/app-release-unsigned.apk" \
  "koi-portal-debug.apk:${REPO_ROOT}/target/packages/koi-portal-debug.apk" \
  "koi-portal-release.apk:${REPO_ROOT}/target/packages/koi-portal-release.apk"; do
  apk_name="${apk_pair%%:*}"
  apk_src="${apk_pair#*:}"
  if [[ -f "${apk_src}" && ! -f "${PKG_ROOT}/opt/koi/${apk_name}" ]]; then
    install -m 0644 "${apk_src}" "${PKG_ROOT}/opt/koi/${apk_name}"
  fi
done

cat > "${PKG_ROOT}/DEBIAN/control" <<EOF
Package: koi
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Maintainer: Koi Project <maintainers@koi.invalid>
Description: Keeper-native Android agent runtime and Fish Owner Plane v1.2 node
 Koi exposes managed Android phones (Redroid, AVD, Physical ADB) as live
 interactive panes for Fishtank while providing an ultra-low-token CLI and
 MCP server with zero-leak Keeper credential injection.
EOF

cat > "${PKG_ROOT}/DEBIAN/postinst" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
chown root:root /opt/koi /opt/koi/koi-runtime /usr/bin/koi
chmod 0755 /opt/koi /opt/koi/koi-runtime /usr/bin/koi
EOF
chmod 0755 "${PKG_ROOT}/DEBIAN/postinst"

DEB_PATH="${OUT_DIR}/koi_${VERSION}_${ARCH}.deb"
dpkg-deb --build --root-owner-group "${PKG_ROOT}" "${DEB_PATH}"
echo "Built ${DEB_PATH}"
