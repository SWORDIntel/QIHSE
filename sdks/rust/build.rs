use std::{env, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=QIHSE_LIB_DIR");
    if env::var_os("CARGO_FEATURE_QKP_ADMIN_AUTH_PREVIEW").is_none() { return; }
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("Cargo manifest directory"));
    let dir = env::var_os("QIHSE_LIB_DIR").map(PathBuf::from)
        .unwrap_or_else(|| root.join("../.."));
    let dir = dir.canonicalize().expect("QIHSE_LIB_DIR must be an existing library directory");
    assert!(dir.join("libqihse.so").is_file(), "qkp-admin-auth-preview needs libqihse.so in QIHSE_LIB_DIR (or the repository root)");
    println!("cargo:rustc-link-search=native={}", dir.display());
    println!("cargo:rustc-link-lib=dylib=qihse");
    // Deliberately no checkout-specific runtime rpath; configure the loader separately.
}
