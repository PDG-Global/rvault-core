// SPDX-License-Identifier: AGPL-3.0-or-later
//! Generate `include/rvault_ffi.h` from the exported C ABI via cbindgen.
//!
//! Best-effort: if cbindgen cannot run (e.g. a sandboxed/offline build), we
//! warn and leave the committed header in place rather than failing the build.

fn main() {
    println!("cargo:rerun-if-changed=src/c_api.rs");
    println!("cargo:rerun-if-changed=src/error.rs");
    println!("cargo:rerun-if-changed=src/ffi_util.rs");
    println!("cargo:rerun-if-changed=cbindgen.toml");

    let crate_dir = match std::env::var("CARGO_MANIFEST_DIR") {
        Ok(d) => d,
        Err(_) => return,
    };
    let out = std::path::Path::new(&crate_dir).join("include/rvault_ffi.h");

    let config = cbindgen::Config::from_root_or_default(&crate_dir);
    match cbindgen::Builder::new()
        .with_crate(&crate_dir)
        .with_config(config)
        .generate()
    {
        Ok(bindings) => {
            bindings.write_to_file(&out);
        }
        Err(e) => {
            println!("cargo:warning=cbindgen failed to generate header: {e}");
        }
    }
}
