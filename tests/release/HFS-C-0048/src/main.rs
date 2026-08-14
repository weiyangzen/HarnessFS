#![forbid(unsafe_code)]

use harnessfs_namespace_linearizability::check_directory;

fn main() {
    let mut arguments = std::env::args().skip(1);
    let Some(directory) = arguments.next() else {
        eprintln!("usage: harnessfs-namespace-linearizability HISTORY_DIRECTORY");
        std::process::exit(2);
    };
    if arguments.next().is_some() {
        eprintln!("exactly one history directory is required");
        std::process::exit(2);
    }
    match check_directory(directory) {
        Ok(report) => println!("{}", report.to_json()),
        Err(error) => {
            eprintln!("namespace linearizability check failed: {error}");
            std::process::exit(1);
        }
    }
}
