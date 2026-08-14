fn main() {
    if let Err(error) = harnessfs_community_compatibility_manifest::main_entry(std::env::args()) {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
