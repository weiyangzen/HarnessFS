#![forbid(unsafe_code)]

use std::path::Path;

use harnessfs_failover_linearizability::ndjson::{check_ndjson_file, check_ndjson_reader};
use harnessfs_failover_linearizability::{check_files, history_paths};

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments.is_empty() {
        eprintln!(
            "usage: harnessfs-failover-linearizability [--ndjson PATH|-] | HISTORY_OR_DIRECTORY ..."
        );
        std::process::exit(2);
    }
    if arguments[0] == "--ndjson" {
        if arguments.len() != 2 {
            eprintln!("usage: harnessfs-failover-linearizability --ndjson <PATH|->");
            std::process::exit(2);
        }
        let res = if arguments[1] == "-" {
            check_ndjson_reader(std::io::stdin().lock())
        } else {
            check_ndjson_file(Path::new(&arguments[1]))
        };
        match res {
            Ok(rep) => {
                println!(
                    "validated NDJSON client history: {} records, {} ops, {} epoch fences, {} dedup retries",
                    rep.records,
                    rep.operations_checked,
                    rep.epoch_fences,
                    rep.deduplicated_retries
                );
                return;
            }
            Err(error) => {
                eprintln!("NDJSON linearizability check failed: {error}");
                std::process::exit(1);
            }
        }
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
