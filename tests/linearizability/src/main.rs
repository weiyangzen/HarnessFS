#![forbid(unsafe_code)]

use harnessfs_failover_linearizability::{check_files, history_paths};

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments.is_empty() {
        eprintln!("usage: harnessfs-failover-linearizability HISTORY_OR_DIRECTORY ...");
        std::process::exit(2);
    }
    let result = history_paths(&arguments).and_then(|paths| check_files(&paths));
    match result {
        Ok(report) => println!(
            "validated {} Community failover histories: {} linearized mutations, {} lost-reply retries, {} refused mutations, {} denied cached writes",
            report.histories,
            report.logical_mutations,
            report.lost_reply_retries,
            report.refused_mutations,
            report.denied_cached_writes
        ),
        Err(error) => {
            eprintln!("linearizability check failed: {error}");
            std::process::exit(1);
        }
    }
}
