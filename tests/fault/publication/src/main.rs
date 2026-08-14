fn main() {
    if let Err(error) = harnessfs_publication_crash_matrix::main_entry(std::env::args()) {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
