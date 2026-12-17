// SPDX-License-Identifier: AGPL-3.0-or-later
// Empty translation unit: this target exists purely to re-export the
// rvault_ffi.h C header (via shim.h/module.modulemap) and link against the
// static library shipped in RvaultFFI.xcframework. Xcode's integrated
// SwiftPM build (unlike `swift build`) requires at least one real source
// file to produce an object file for the target, so this file exists to
// satisfy that requirement.
#include "shim.h"
