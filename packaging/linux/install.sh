#!/usr/bin/env bash
set -euo pipefail

# Koi Linux Installer
# Installs root-owned 0755 /opt/koi/koi-runtime (Keeper autonomous-pairing compliant),
# /usr/local/bin/koi, companion Portal APKs (when bundled), and systemd user unit.

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="/opt/koi"
BIN_DIR="/usr/local/bin"
SYSTEMD_USER_DIR="/usr/lib/systemd/user"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: Please run this installer as root (e.g. sudo bash install.sh)." >&2
  exit 1
fi

locate_asset() {
  local name="$1"
  for candidate in \
    "${SCRIPT_DIR}/${name}" \
    "${SCRIPT_DIR}/../${name}" \
    "${SCRIPT_DIR}/../../target/release/${name}" \
    "${SCRIPT_DIR}/../../target/packages/${name}"; do
    if [[ -f "${candidate}" ]]; then
      printf '%s\n' "${candidate}"
      return 0
    fi
  done
  return 1
}

locate_first_existing() {
  for candidate in "$@"; do
    if [[ -f "${candidate}" ]]; then
      printf '%s\n' "${candidate}"
      return 0
    fi
  done
  return 1
}

RUNTIME_BIN="$(locate_asset "koi-runtime" || true)"
CLI_BIN="$(locate_asset "koi" || true)"
SERVICE_FILE="$(locate_asset "koi-runtime.service" || true)"
if [[ -z "${SERVICE_FILE}" && -f "${SCRIPT_DIR}/systemd/koi-runtime.service" ]]; then
  SERVICE_FILE="${SCRIPT_DIR}/systemd/koi-runtime.service"
elif [[ -z "${SERVICE_FILE}" && -f "${SCRIPT_DIR}/../systemd/koi-runtime.service" ]]; then
  SERVICE_FILE="${SCRIPT_DIR}/../systemd/koi-runtime.service"
fi

if [[ -z "${RUNTIME_BIN}" ]]; then
  echo "ERROR: koi-runtime binary not found adjacent to install.sh or in target/release." >&2
  exit 1
fi

if [[ -z "${CLI_BIN}" ]]; then
  echo "ERROR: koi CLI binary not found adjacent to install.sh or in target/release." >&2
  exit 1
fi

install -d -o root -g root -m 0755 "${INSTALL_DIR}"
install -d -o root -g root -m 0755 "${BIN_DIR}"
install -d -o root -g root -m 0755 "${SYSTEMD_USER_DIR}"

install -o root -g root -m 0755 "${RUNTIME_BIN}" "${INSTALL_DIR}/koi-runtime"
install -o root -g root -m 0755 "${CLI_BIN}" "${BIN_DIR}/koi"

DEBUG_APK="$(locate_first_existing \
  "${SCRIPT_DIR}/koi-portal-debug.apk" \
  "${SCRIPT_DIR}/../koi-portal-debug.apk" \
  "${SCRIPT_DIR}/../../android/koi-portal/app/build/outputs/apk/debug/app-debug.apk" \
  "${SCRIPT_DIR}/../../target/packages/koi-portal-debug.apk" \
  || true)"
if [[ -n "${DEBUG_APK}" ]]; then
  install -o root -g root -m 0644 "${DEBUG_APK}" "${INSTALL_DIR}/koi-portal-debug.apk"
  echo "Installed ${INSTALL_DIR}/koi-portal-debug.apk (from ${DEBUG_APK})"
fi

RELEASE_APK="$(locate_first_existing \
  "${SCRIPT_DIR}/koi-portal-release.apk" \
  "${SCRIPT_DIR}/../koi-portal-release.apk" \
  "${SCRIPT_DIR}/../../android/koi-portal/app/build/outputs/apk/release/app-release.apk" \
  "${SCRIPT_DIR}/../../android/koi-portal/app/build/outputs/apk/release/app-release-unsigned.apk" \
  "${SCRIPT_DIR}/../../target/packages/koi-portal-release.apk" \
  || true)"
if [[ -n "${RELEASE_APK}" ]]; then
  install -o root -g root -m 0644 "${RELEASE_APK}" "${INSTALL_DIR}/koi-portal-release.apk"
  echo "Installed ${INSTALL_DIR}/koi-portal-release.apk (from ${RELEASE_APK})"
fi

if [[ -n "${SERVICE_FILE}" && -f "${SERVICE_FILE}" ]]; then
  install -o root -g root -m 0644 "${SERVICE_FILE}" "${SYSTEMD_USER_DIR}/koi-runtime.service"
  echo "Installed ${SYSTEMD_USER_DIR}/koi-runtime.service"
fi

echo ""
echo "Koi installed cleanly:"
echo "  Daemon : ${INSTALL_DIR}/koi-runtime (root:root 0755)"
echo "  CLI    : ${BIN_DIR}/koi (root:root 0755)"
echo ""
echo "Enable and start as your desktop/agent user (NOT root) so Keeper IPC is reachable:"
echo "  systemctl --user daemon-reload"
echo "  systemctl --user enable --now koi-runtime.service"
echo "  /opt/koi/koi-runtime --print-pairing-snippet"
