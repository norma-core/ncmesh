#!/usr/bin/env bash
set -euo pipefail

# NOTE: This script assembles the local unsigned / ad-hoc signed `.liveLocal`
# development bundle (`NcmeshApp` only via SwiftPM). It does NOT compile or embed
# `MeshTunnelExtension.systemextension`, which requires Apple Developer ID signing
# and Network Extension entitlements. For signed System Extension builds, generate
# the Xcode project with:
#   xcodegen generate --spec project.yml

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MACOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
BUILD_CONFIG="${1:-release}"

export CLANG_MODULE_CACHE_PATH="${CLANG_MODULE_CACHE_PATH:-/tmp/ncmesh-clang-cache}"
export SWIFTPM_MODULECACHE_OVERRIDE="${SWIFTPM_MODULECACHE_OVERRIDE:-/tmp/ncmesh-swift-cache}"

"${SCRIPT_DIR}/build-rust.sh" "${BUILD_CONFIG}"

SWIFT_CMD=(swift)
SWIFT_EXTRA_FLAGS=()
if [[ "$(uname -m)" == "x86_64" ]] && arch -arm64 true 2>/dev/null; then
  SWIFT_CMD=(arch -arm64 swift)
  SWIFT_EXTRA_FLAGS+=(--triple arm64-apple-macosx14.0)
fi

echo "==> Building SwiftPM executable NcmeshApp (${BUILD_CONFIG})"
(
  cd "${MACOS_DIR}"
  "${SWIFT_CMD[@]}" build --disable-sandbox "${SWIFT_EXTRA_FLAGS[@]}" -c "${BUILD_CONFIG}" --product NcmeshApp
)

BIN_DIR="$(cd "${MACOS_DIR}" && "${SWIFT_CMD[@]}" build --disable-sandbox "${SWIFT_EXTRA_FLAGS[@]}" -c "${BUILD_CONFIG}" --show-bin-path)"
EXEC_PATH="${BIN_DIR}/NcmeshApp"
if [[ ! -x "${EXEC_PATH}" ]]; then
  echo "ERROR: Expected executable not found at ${EXEC_PATH}" >&2
  exit 1
fi

APP_BUNDLE="${MACOS_DIR}/build/ncmesh.app"
CONTENTS_DIR="${APP_BUNDLE}/Contents"
MACOS_BIN_DIR="${CONTENTS_DIR}/MacOS"
RESOURCES_DIR="${CONTENTS_DIR}/Resources"

rm -rf "${APP_BUNDLE}"
mkdir -p "${MACOS_BIN_DIR}" "${RESOURCES_DIR}"

cp "${EXEC_PATH}" "${MACOS_BIN_DIR}/NcmeshApp"
chmod +x "${MACOS_BIN_DIR}/NcmeshApp"
ICON_PATH="${MACOS_DIR}/AppResources/AppIcon.icns"
if [[ ! -f "${ICON_PATH}" ]]; then
  echo "ERROR: Expected app icon not found at ${ICON_PATH} (run ./Scripts/generate-icon.sh)" >&2
  exit 1
fi
cp "${ICON_PATH}" "${RESOURCES_DIR}/AppIcon.icns"
cp "${MACOS_DIR}/AppResources/Info.plist" "${CONTENTS_DIR}/Info.plist"
BUILD_NUMBER="${BUILD_NUMBER:-1}"
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion ${BUILD_NUMBER}" "${CONTENTS_DIR}/Info.plist"
printf 'APPL????' > "${CONTENTS_DIR}/PkgInfo"

if grep -Fq '$(' "${CONTENTS_DIR}/Info.plist"; then
  echo "ERROR: Unexpanded Xcode build variable found in ${CONTENTS_DIR}/Info.plist" >&2
  exit 1
fi

if command -v plutil >/dev/null 2>&1; then
  plutil -lint "${CONTENTS_DIR}/Info.plist" >/dev/null
fi

if command -v codesign >/dev/null 2>&1; then
  codesign --force --deep --sign - "${APP_BUNDLE}" >/dev/null 2>&1 || true
fi

echo "==> Assembled ${APP_BUNDLE}"
otool -L "${MACOS_BIN_DIR}/NcmeshApp"
