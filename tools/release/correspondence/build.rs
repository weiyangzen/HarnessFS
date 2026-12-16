use std::path::Path;

fn main() {
    println!("cargo:rerun-if-env-changed=OPENSSL_LIB_DIR");
    println!("cargo:rerun-if-env-changed=OPENSSL_DIR");
    if let Ok(lib_dir) = std::env::var("OPENSSL_LIB_DIR") {
        println!("cargo:rustc-link-search=native={lib_dir}");
    } else if let Ok(root_dir) = std::env::var("OPENSSL_DIR") {
        println!("cargo:rustc-link-search=native={root_dir}/lib");
    } else {
        for candidate in [
            "/opt/homebrew/opt/openssl@3/lib",
            "/usr/local/opt/openssl@3/lib",
        ] {
            if Path::new(candidate).is_dir() {
                println!("cargo:rustc-link-search=native={candidate}");
                break;
            }
        }
    }
    println!("cargo:rustc-link-lib=crypto");
    println!("cargo:rustc-link-lib=z");
}
