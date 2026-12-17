use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").unwrap();
    let qihse_path = PathBuf::from(manifest_dir)
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_string_lossy()
        .to_string();

    // Tell cargo to look for shared libraries in the specified directory
    println!("cargo:rustc-link-search=native={}", qihse_path);
    // Tell cargo to tell rustc to link the qihse shared library.
    println!("cargo:rustc-link-lib=dylib=qihse");

    // The bindgen::Builder is the main entry point
    // to bindgen, and lets you build up options for
    // the resulting bindings.
    let bindings = bindgen::Builder::default()
        // The input header we would like to generate
        // bindings for.
        .header("wrapper.h")
        // glibc's private FILE is only used behind pointers here; bindgen's
        // opaque one-byte stand-in must not emit a contradictory layout test.
        .blocklist_type("^_IO_FILE$")
        .raw_line("pub type _IO_FILE = ::std::ffi::c_void;")
        // Add include path
        .clang_arg(format!("-I{}/include", qihse_path))
        .clang_arg(format!("-I{}/algorithms", qihse_path))
        .clang_arg(format!("-I{}/memory/include", qihse_path))
        .clang_arg(format!("-I{}/core", qihse_path))
        .clang_arg("-D_GNU_SOURCE")
        // Tell cargo to invalidate the built crate whenever any of the
        // included header files changed.
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        // Finish the builder and generate the bindings.
        .generate()
        // Unwrap the Result and panic on failure.
        .expect("Unable to generate bindings");

    // Write the bindings to the $OUT_DIR/bindings.rs file.
    let out_path = PathBuf::from(env::var("OUT_DIR").unwrap());
    bindings
        .write_to_file(out_path.join("bindings.rs"))
        .expect("Couldn't write bindings!");
}
