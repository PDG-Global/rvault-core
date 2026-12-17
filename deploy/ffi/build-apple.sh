#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Build rvault-ffi as an Apple xcframework: a macOS-universal static lib
# (aarch64-apple-darwin + x86_64-apple-darwin, lipo'd together), an iOS-device
# static lib (aarch64-apple-ios), and an iOS-simulator static lib
# (aarch64-apple-ios-sim), bundled with the committed C header
# (include/rvault_ffi.h) via `xcodebuild -create-xcframework`.
#
# Usage:
#   deploy/ffi/build-apple.sh
#
# Output:
#   deploy/ffi/RvaultFFI.xcframework
#
# No-ops (with a clear message) on non-macOS hosts, since `lipo` and
# `xcodebuild` don't exist there.

set -euo pipefail

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Locate the Rust workspace in either repo layout: crates/ at the repo root
# (public rvault-core), or under rvault/ (the private monorepo).
resolve_rvault_dir() {
  local base
  base="$(cd "${SCRIPT_DIR}/../.." && pwd)"
  if [[ -f "${base}/Cargo.toml" ]]; then
    printf '%s\n' "${base}"
  elif [[ -f "${base}/rvault/Cargo.toml" ]]; then
    printf '%s\n' "${base}/rvault"
  else
    echo "error: cannot locate the Rust workspace (no Cargo.toml at ${base} or ${base}/rvault)" >&2
    return 1
  fi
}

# NB: assign before `readonly` — `readonly VAR="$(...)"` masks the
# substitution's exit status, which would let a failed resolution continue.
RVAULT_DIR_RESOLVED="$(resolve_rvault_dir)"
readonly RVAULT_DIR="${RVAULT_DIR_RESOLVED}"
readonly TARGET_DIR="${RVAULT_DIR}/target"
readonly OUT_DIR="${SCRIPT_DIR}"
readonly XCFRAMEWORK="${OUT_DIR}/RvaultFFI.xcframework"
readonly HEADER_DIR="${RVAULT_DIR}/crates/rvault-ffi/include"
readonly LIB_NAME="librvault_ffi.a"
readonly CRATE_NAME="rvault-ffi"

if [[ "${1:-}" == "--print-workspace" ]]; then
  echo "${RVAULT_DIR}"
  exit 0
fi

readonly TARGET_MACOS_ARM="aarch64-apple-darwin"
readonly TARGET_MACOS_X86="x86_64-apple-darwin"
readonly TARGET_IOS_DEVICE="aarch64-apple-ios"
readonly TARGET_IOS_SIM="aarch64-apple-ios-sim"

# Exported C symbols every build must retain (checked with `nm -gU`). Mirrors
# the public C ABI declared in include/rvault_ffi.h.
readonly EXPECTED_SYMBOLS=(
    "_rvault_open"
    "_rvault_create"
    "_rvault_free"
    "_rvault_string_free"
    "_rvault_last_error"
    "_rvault_add_login"
    "_rvault_get"
    "_rvault_list"
    "_rvault_generate_password"
    "_rvault_totp_now"
    "_rvault_sync"
    "_rvault_sync_server_url"
    "_rvault_pair_invite"
    "_rvault_pair_poll_join"
    "_rvault_pair_join_free"
    "_rvault_pair_approve"
    "_rvault_pair_invite_state_free"
    "_rvault_pair_join"
    "_rvault_pair_confirm_match"
    "_rvault_pair_join_sas"
    "_rvault_pair_finish"
    "_rvault_pair_join_state_free"
    "_rvault_device_list"
    "_rvault_device_self"
    "_rvault_device_revoke"
    "_rvault_key_rotate"
)

log_info() { echo "[INFO] $1"; }
log_success() { echo "[SUCCESS] $1"; }
log_warn() { echo "[WARN] $1"; }
log_error() { echo "[ERROR] $1"; }
log_step() { echo "[STEP] $1"; }

# ---------------------------------------------------------------------------
# Host guard: this script only does anything useful on macOS with Xcode CLI
# tools installed (lipo, xcodebuild). On any other host, no-op cleanly.
# ---------------------------------------------------------------------------
if [[ "$(uname -s)" != "Darwin" ]]; then
    log_warn "Not running on macOS (uname is $(uname -s)); Apple builds require lipo/xcodebuild."
    log_warn "No-op: skipping build-apple.sh."
    exit 0
fi

if ! command -v lipo &>/dev/null || ! command -v xcodebuild &>/dev/null; then
    log_warn "lipo and/or xcodebuild not found on PATH (install Xcode command line tools)."
    log_warn "No-op: skipping build-apple.sh."
    exit 0
fi

if ! command -v cargo &>/dev/null; then
    log_error "cargo not found. Install Rust: https://rustup.rs/"
    exit 1
fi

if [[ ! -f "${HEADER_DIR}/rvault_ffi.h" ]]; then
    log_error "Header not found: ${HEADER_DIR}/rvault_ffi.h"
    exit 1
fi

ensure_target() {
    local target="$1"
    if ! rustup target list --installed 2>/dev/null | grep -qx "${target}"; then
        log_step "Installing missing rustup target: ${target}"
        rustup target add "${target}"
    fi
}

build_target() {
    local target="$1"
    log_step "Building ${CRATE_NAME} for ${target} (release)..."
    (
        cd "${RVAULT_DIR}"
        cargo build --release --target "${target}" -p "${CRATE_NAME}"
    )
    local lib_path="${TARGET_DIR}/${target}/release/${LIB_NAME}"
    if [[ ! -f "${lib_path}" ]]; then
        log_error "Build succeeded but library not found: ${lib_path}"
        exit 1
    fi
    log_success "Built ${lib_path}"
}

verify_symbols() {
    local lib_path="$1"
    local label="$2"
    log_step "Verifying exported symbols in ${label} (nm -gU)..."
    local symbol_dump
    symbol_dump="$(nm -gU "${lib_path}" 2>/dev/null || true)"
    local missing=()
    for sym in "${EXPECTED_SYMBOLS[@]}"; do
        if ! grep -q "${sym}\$" <<<"${symbol_dump}"; then
            missing+=("${sym}")
        fi
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        log_error "Missing expected symbols in ${label}:"
        for sym in "${missing[@]}"; do
            echo "    - ${sym}"
        done
        exit 1
    fi
    log_success "All ${#EXPECTED_SYMBOLS[@]} expected symbols present in ${label}."
}

# ---------------------------------------------------------------------------
# 1. macOS universal (arm64 + x86_64)
# ---------------------------------------------------------------------------
ensure_target "${TARGET_MACOS_ARM}"
ensure_target "${TARGET_MACOS_X86}"

build_target "${TARGET_MACOS_ARM}"
build_target "${TARGET_MACOS_X86}"

readonly MACOS_UNIVERSAL_DIR="${OUT_DIR}/build/macos-universal"
mkdir -p "${MACOS_UNIVERSAL_DIR}"
readonly MACOS_UNIVERSAL_LIB="${MACOS_UNIVERSAL_DIR}/${LIB_NAME}"

log_step "lipo-creating macOS-universal static lib..."
lipo -create \
    "${TARGET_DIR}/${TARGET_MACOS_ARM}/release/${LIB_NAME}" \
    "${TARGET_DIR}/${TARGET_MACOS_X86}/release/${LIB_NAME}" \
    -output "${MACOS_UNIVERSAL_LIB}"
log_success "Built ${MACOS_UNIVERSAL_LIB}"

verify_symbols "${MACOS_UNIVERSAL_LIB}" "macOS-universal lib"

# ---------------------------------------------------------------------------
# 2. iOS device + simulator
# ---------------------------------------------------------------------------
ensure_target "${TARGET_IOS_DEVICE}"
ensure_target "${TARGET_IOS_SIM}"

build_target "${TARGET_IOS_DEVICE}"
build_target "${TARGET_IOS_SIM}"

readonly IOS_DEVICE_LIB="${TARGET_DIR}/${TARGET_IOS_DEVICE}/release/${LIB_NAME}"
readonly IOS_SIM_LIB="${TARGET_DIR}/${TARGET_IOS_SIM}/release/${LIB_NAME}"

# ---------------------------------------------------------------------------
# 3. Package as an xcframework (macOS-universal + iOS device + iOS sim), with
#    the header bundled into each slice.
# ---------------------------------------------------------------------------
if [[ -d "${XCFRAMEWORK}" ]]; then
    log_step "Removing existing ${XCFRAMEWORK}..."
    rm -rf "${XCFRAMEWORK}"
fi

log_step "Creating xcframework..."
xcodebuild -create-xcframework \
    -library "${MACOS_UNIVERSAL_LIB}" -headers "${HEADER_DIR}" \
    -library "${IOS_DEVICE_LIB}" -headers "${HEADER_DIR}" \
    -library "${IOS_SIM_LIB}" -headers "${HEADER_DIR}" \
    -output "${XCFRAMEWORK}"

log_success "Built ${XCFRAMEWORK}"

echo ""
echo "============================================================================="
log_success "Apple build complete."
echo "============================================================================="
echo "  macOS-universal lib: ${MACOS_UNIVERSAL_LIB}"
echo "  iOS-device lib:      ${IOS_DEVICE_LIB}"
echo "  iOS-sim lib:         ${IOS_SIM_LIB}"
echo "  xcframework:         ${XCFRAMEWORK}"
echo ""
