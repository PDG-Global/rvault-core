#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Build rvault-ffi for the host, compile smoke.c against the resulting
# static lib + the committed C header, and run it.
#
# Usage:
#   deploy/ffi/smoke/build-and-run.sh
#
# Exit status is the smoke binary's exit status (0 == "SMOKE OK").

set -euo pipefail

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly RVAULT_DIR="$(cd "${SCRIPT_DIR}/../../../rvault" && pwd)"
readonly HEADER_DIR="${RVAULT_DIR}/crates/rvault-ffi/include"
readonly LIB_PATH="${RVAULT_DIR}/target/release/librvault_ffi.a"
readonly SMOKE_SRC="${SCRIPT_DIR}/smoke.c"
readonly SMOKE_BIN="${SCRIPT_DIR}/smoke_bin"

log_info() { echo "[INFO] $1"; }
log_success() { echo "[SUCCESS] $1"; }
log_error() { echo "[ERROR] $1"; }
log_step() { echo "[STEP] $1"; }

CC="${CC:-cc}"

if ! command -v "${CC}" &>/dev/null; then
    log_error "No C compiler found (looked for '${CC}'). Install Xcode CLI tools or set CC."
    exit 1
fi

if ! command -v cargo &>/dev/null; then
    log_error "cargo not found. Install Rust: https://rustup.rs/"
    exit 1
fi

log_step "Building rvault-ffi (host release, staticlib)..."
(
    cd "${RVAULT_DIR}"
    cargo build -p rvault-ffi --release
)

if [[ ! -f "${LIB_PATH}" ]]; then
    log_error "Expected static lib not found: ${LIB_PATH}"
    exit 1
fi
log_success "Built ${LIB_PATH}"

# macOS's staticlib links against Security/CoreFoundation via system deps
# pulled in transitively (getrandom etc.); on Linux libpthread/libdl/libm
# generally suffice.
EXTRA_LIBS=()
if [[ "$(uname -s)" == "Darwin" ]]; then
    EXTRA_LIBS+=(-framework Security -framework CoreFoundation)
else
    EXTRA_LIBS+=(-lpthread -ldl -lm)
fi

log_step "Compiling smoke.c against ${LIB_PATH}..."
"${CC}" -std=c11 -Wall -Wextra \
    -I "${HEADER_DIR}" \
    "${SMOKE_SRC}" \
    "${LIB_PATH}" \
    "${EXTRA_LIBS[@]}" \
    -o "${SMOKE_BIN}"
log_success "Built ${SMOKE_BIN}"

log_step "Running smoke test..."
status=0
"${SMOKE_BIN}" || status=$?

rm -f "${SMOKE_BIN}"

exit "${status}"
