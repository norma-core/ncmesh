#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MACOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${MACOS_DIR}/../../../.." && pwd)"

PROFILE="${1:-release}"
CARGO_FLAGS=(--offline)
if [[ "${PROFILE}" == "release" ]]; then
  CARGO_FLAGS+=(--release)
fi

export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-14.0}"

TOOLCHAIN_BIN="${HOME}/.rustup/toolchains/1.99.0-aarch64-apple-darwin/bin"
if [[ -x "${TOOLCHAIN_BIN}/cargo" ]]; then
  export PATH="${TOOLCHAIN_BIN}:${PATH}"
  CARGO_CMD=("${TOOLCHAIN_BIN}/cargo")
else
  CARGO_CMD=(cargo +1.99.0)
fi

echo "==> Building ncmesh-vpn-core (${PROFILE}) with ${CARGO_CMD[*]} (MACOSX_DEPLOYMENT_TARGET=${MACOSX_DEPLOYMENT_TARGET})"
(
  cd "${REPO_ROOT}"
  "${CARGO_CMD[@]}" build "${CARGO_FLAGS[@]}" -p ncmesh-vpn-core
)

LIB_PATH="${REPO_ROOT}/target/${PROFILE}/libncmesh_vpn_core.a"
if [[ ! -f "${LIB_PATH}" ]]; then
  echo "ERROR: Expected static library not found at ${LIB_PATH}" >&2
  exit 1
fi

echo "==> Built ${LIB_PATH} ($(du -h "${LIB_PATH}" | awk '{print $1}'))"
