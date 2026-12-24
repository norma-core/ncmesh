#!/usr/bin/env bash
set -euo pipefail

# Builds a signed macOS app bundle with the embedded MeshTunnelExtension
# System Extension via XcodeGen + xcodebuild.
#
# Usage:
#   DEVELOPMENT_TEAM=<10-CHAR-TEAM-ID> ./Scripts/build-signed-app.sh [Release|Debug]
#
# If DEVELOPMENT_TEAM is omitted, the script attempts to read the Team ID from
# an installed "Developer ID Application" or "Apple Development" certificate.
#
# Notes:
# - Local testing uses Mac App Development automatic provisioning (`packet-tunnel-provider`).
# - For notarized Developer ID distribution outside the Mac App Store, export an archive
#   with a Developer ID Provisioning Profile that includes `packet-tunnel-provider-systemextension`.
# - macOS requires the host app to be launched from /Applications to activate System Extensions.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MACOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
BUILD_CONFIG="${1:-Release}"
BUILD_NUMBER="${BUILD_NUMBER:-$(date -u +%Y%m%d%H%M)}"
DERIVED_DATA="${MACOS_DIR}/build/DerivedData"
OUT_APP="${MACOS_DIR}/build/ncmesh-signed.app"

if [[ -z "${DEVELOPMENT_TEAM:-}" ]]; then
  DETECTED_TEAM="$(
    security find-identity -v -p codesigning 2>/dev/null \
      | sed -n 's/.*Developer ID Application:.*(\([A-Z0-9]\{10\}\)).*/\1/p' \
      | head -n 1
  )"
  if [[ -z "${DETECTED_TEAM}" ]]; then
    DETECTED_TEAM="$(
      security find-identity -v -p codesigning 2>/dev/null \
        | sed -n 's/.*Apple Development:.*(\([A-Z0-9]\{10\}\)).*/\1/p' \
        | head -n 1
    )"
  fi
  DEVELOPMENT_TEAM="${DETECTED_TEAM}"
fi

if [[ -z "${DEVELOPMENT_TEAM}" ]]; then
  echo "ERROR: Could not detect DEVELOPMENT_TEAM. Pass DEVELOPMENT_TEAM=<TEAM_ID>." >&2
  exit 1
fi

if ! command -v xcodegen >/dev/null 2>&1; then
  echo "ERROR: xcodegen not found (install via 'brew install xcodegen')." >&2
  exit 1
fi

echo "==> Generating Xcode project (${MACOS_DIR}/NcmeshDesktop.xcodeproj)"
(
  cd "${MACOS_DIR}"
  xcodegen generate --spec project.yml
)

echo "==> Building signed NcmeshDesktop (${BUILD_CONFIG}, team=${DEVELOPMENT_TEAM}, build=${BUILD_NUMBER})"
xcodebuild \
  -project "${MACOS_DIR}/NcmeshDesktop.xcodeproj" \
  -scheme NcmeshDesktop \
  -configuration "${BUILD_CONFIG}" \
  -destination 'platform=macOS,arch=arm64' \
  -derivedDataPath "${DERIVED_DATA}" \
  "DEVELOPMENT_TEAM=${DEVELOPMENT_TEAM}" \
  "CURRENT_PROJECT_VERSION=${BUILD_NUMBER}" \
  -allowProvisioningUpdates \
  -allowProvisioningDeviceRegistration \
  build

BUILT_APP="${DERIVED_DATA}/Build/Products/${BUILD_CONFIG}/NcmeshApp.app"
if [[ ! -d "${BUILT_APP}" ]]; then
  echo "ERROR: Expected signed app not found at ${BUILT_APP}" >&2
  exit 1
fi

rm -rf "${OUT_APP}"
ditto "${BUILT_APP}" "${OUT_APP}"

echo "==> Verifying code signature on ${OUT_APP}"
codesign --verify --deep --strict --verbose=2 "${OUT_APP}"

echo ""
echo "==> Signed app ready: ${OUT_APP}"
echo "    To activate MeshTunnelExtension on macOS, copy to /Applications and launch:"
echo "      rm -rf /Applications/ncmesh.app && ditto \"${OUT_APP}\" /Applications/ncmesh.app && open /Applications/ncmesh.app"
