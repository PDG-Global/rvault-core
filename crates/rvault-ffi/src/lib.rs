// SPDX-License-Identifier: AGPL-3.0-or-later
//! `rvault-ffi` — a C ABI over `rvault-core` for native apps (iOS/Android/etc).
//!
//! This crate is the client-side foundation all native front-ends build on. It
//! is `unsafe` FFI, so two invariants dominate the design:
//!
//! 1. **No panic crosses the C ABI.** Every `extern "C"` function body runs
//!    inside [`ffi_util::catch_boundary`], which converts an unwind into
//!    `RVAULT_ERR_PANIC`.
//! 2. **Secrets never linger.** The master password crosses as raw bytes,
//!    copied into a `Zeroizing` buffer, used, and wiped — never retained, never
//!    required to be UTF-8. Returned strings (which may carry item passwords /
//!    TOTP secrets) are zeroized by [`ffi_util::rvault_string_free`]. Nothing
//!    here logs.
//!
//! See `error` for the code table, `ffi_util` for the boundary plumbing,
//! `ffi_core` for the safe wrapped logic, and `c_api` for the exported symbols.

pub mod error;
pub mod ffi_core;
pub mod ffi_util;

mod c_api;

/// The Android JNI frontend. Target-gated: it exports
/// `Java_com_pdgglobal_rvault_core_RvaultCore_*` symbols over the SAME
/// [`ffi_core`] module the C ABI wraps, so the two frontends cannot drift. The
/// host build compiles none of it.
#[cfg(target_os = "android")]
mod jni_api;

pub use c_api::*;
pub use error::*;
pub use ffi_util::rvault_string_free;
