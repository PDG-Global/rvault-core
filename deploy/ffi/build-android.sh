#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Build rvault-ffi as Android jniLibs: a librvault_ffi.so per ABI
# (arm64-v8a, armeabi-v7a, x86_64, x86), suitable for dropping directly into
# an Android app's `src/main/jniLibs/` tree.
#
# Prefers `cargo ndk` (https://github.com/cargo-ndk/cargo-ndk); falls back to
# a manual per-target build with NDK clang/llvm-ar wired in via
# CARGO_TARGET_*_LINKER/CC/AR if cargo-ndk is not installed.
#
# Usage:
#   deploy/ffi/build-android.sh [output_dir]
#
#   output_dir defaults to deploy/ffi/jniLibs
#
# Env:
#   ANDROID_NDK_HOME  Path to the Android NDK (e.g.
#                     ~/Library/Android/sdk/ndk/27.0.12077973). Required by
#                     the cargo-ndk path (passed via --ndk-path) and by the
#                     manual fallback.

set -euo pipefail

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly RVAULT_DIR="$(cd "${SCRIPT_DIR}/../../rvault" && pwd)"
readonly CRATE_NAME="rvault-ffi"
readonly LIB_NAME="librvault_ffi.so"
readonly OUT_ARG="${1:-${SCRIPT_DIR}/jniLibs}"
mkdir -p "${OUT_ARG}"
readonly JNI_LIBS_DIR="$(cd "${OUT_ARG}" && pwd)"

# rust_target:abi_name pairs, matching Android's jniLibs ABI directory names.
readonly ARCHITECTURES=(
    "aarch64-linux-android:arm64-v8a"
    "armv7-linux-androideabi:armeabi-v7a"
    "x86_64-linux-android:x86_64"
    "i686-linux-android:x86"
)

log_info() { echo "[INFO] $1"; }
log_success() { echo "[SUCCESS] $1"; }
log_warn() { echo "[WARN] $1"; }
log_error() { echo "[ERROR] $1"; }
log_step() { echo "[STEP] $1"; }

if ! command -v cargo &>/dev/null; then
    log_error "cargo not found. Install Rust: https://rustup.rs/"
    exit 1
fi

readonly NDK_HOME="${ANDROID_NDK_HOME:-${HOME}/Library/Android/sdk/ndk/27.0.12077973}"

if [[ ! -d "${NDK_HOME}" ]]; then
    log_error "Android NDK not found at ${NDK_HOME}."
    log_error "Set ANDROID_NDK_HOME to a valid NDK install."
    exit 1
fi

mkdir -p "${JNI_LIBS_DIR}"

log_info "Using NDK: ${NDK_HOME}"
log_info "Output dir: ${JNI_LIBS_DIR}"
echo ""

if command -v cargo-ndk &>/dev/null; then
    log_step "Using cargo-ndk for multi-architecture build"

    (
        cd "${RVAULT_DIR}"
        ANDROID_NDK_HOME="${NDK_HOME}" cargo ndk \
            --target aarch64-linux-android \
            --target armv7-linux-androideabi \
            --target x86_64-linux-android \
            --target i686-linux-android \
            -o "${JNI_LIBS_DIR}" \
            build -p "${CRATE_NAME}" --release
    )

    log_success "cargo-ndk build complete."
else
    log_warn "cargo-ndk not found on PATH; falling back to manual per-target build."
    log_warn "Consider installing it: cargo install cargo-ndk"
    echo ""

    # The NDK ships exactly one prebuilt toolchain per host OS (always the
    # x86_64 build, even on arm64 hosts — e.g. Apple Silicon Macs still use
    # "darwin-x86_64"), so the tag is derived from `uname -s` alone, not
    # `uname -m`.
    case "$(uname -s)" in
        Darwin) HOST_TAG="darwin-x86_64" ;;
        Linux) HOST_TAG="linux-x86_64" ;;
        *)
            log_error "Unsupported host OS for the manual NDK toolchain fallback: $(uname -s)"
            log_error "Install cargo-ndk instead: cargo install cargo-ndk"
            exit 1
            ;;
    esac
    readonly HOST_TAG
    readonly TOOLCHAIN_BIN="${NDK_HOME}/toolchains/llvm/prebuilt/${HOST_TAG}/bin"
    readonly API_LEVEL=21

    if [[ ! -d "${TOOLCHAIN_BIN}" ]]; then
        log_error "NDK toolchain bin dir not found: ${TOOLCHAIN_BIN}"
        log_error "(expected a ${HOST_TAG} prebuilt toolchain layout)"
        exit 1
    fi

    for arch_pair in "${ARCHITECTURES[@]}"; do
        IFS=':' read -r rust_target android_abi <<<"${arch_pair}"

        log_step "Building for ${rust_target} (${android_abi})..."

        clang_prefix="${rust_target}"
        # armv7 uses a different clang triple prefix than its rustc target name.
        if [[ "${rust_target}" == "armv7-linux-androideabi" ]]; then
            clang_prefix="armv7a-linux-androideabi"
        fi

        clang_cc="${TOOLCHAIN_BIN}/${clang_prefix}${API_LEVEL}-clang"
        clang_cxx="${TOOLCHAIN_BIN}/${clang_prefix}${API_LEVEL}-clang++"
        llvm_ar="${TOOLCHAIN_BIN}/llvm-ar"

        if [[ ! -x "${clang_cc}" ]]; then
            log_error "NDK clang not found: ${clang_cc}"
            exit 1
        fi

        case "${rust_target}" in
            aarch64-linux-android)
                export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="${clang_cc}"
                ;;
            armv7-linux-androideabi)
                export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER="${clang_cc}"
                ;;
            x86_64-linux-android)
                export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="${clang_cc}"
                ;;
            i686-linux-android)
                export CARGO_TARGET_I686_LINUX_ANDROID_LINKER="${clang_cc}"
                ;;
        esac
        export CC="${clang_cc}"
        export CXX="${clang_cxx}"
        export AR="${llvm_ar}"

        (
            cd "${RVAULT_DIR}"
            cargo build -p "${CRATE_NAME}" --release --target "${rust_target}"
        )

        mkdir -p "${JNI_LIBS_DIR}/${android_abi}"
        cp "${RVAULT_DIR}/target/${rust_target}/release/${LIB_NAME}" \
            "${JNI_LIBS_DIR}/${android_abi}/"

        log_success "Built ${android_abi}/${LIB_NAME}"
        echo ""

        unset CC CXX AR
    done
fi

# ---------------------------------------------------------------------------
# Verify outputs
# ---------------------------------------------------------------------------
echo ""
log_step "Verifying build outputs..."
all_found=true
for arch_pair in "${ARCHITECTURES[@]}"; do
    IFS=':' read -r _ android_abi <<<"${arch_pair}"
    lib_path="${JNI_LIBS_DIR}/${android_abi}/${LIB_NAME}"
    if [[ -f "${lib_path}" ]]; then
        file_info="$(file "${lib_path}" 2>/dev/null || echo "unknown")"
        echo "  ${android_abi}: $(basename "${lib_path}") - ${file_info}"
    else
        echo "  ${android_abi}: MISSING ${LIB_NAME}"
        all_found=false
    fi
done

echo ""
if [[ "${all_found}" == true ]]; then
    log_success "All Android libraries built successfully under ${JNI_LIBS_DIR}"
else
    log_error "Some Android libraries are missing!"
    exit 1
fi
