#![forbid(unsafe_code)]

use std::path::Path;

use harnessfs_w6_linearizability::{check_w6_ndjson_file, check_w6_ndjson_reader};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 || args.len() > 3 || args[0] != "--ndjson" {
        eprintln!("usage: harnessfs-w6-linearizability --ndjson <PATH|-> [--json-summary]");
        std::process::exit(2);
    }
    let json_summary = args.len() == 3 && args[2] == "--json-summary";
    if args.len() == 3 && !json_summary {
        eprintln!("usage: harnessfs-w6-linearizability --ndjson <PATH|-> [--json-summary]");
        std::process::exit(2);
    }
    let res = if args[1] == "-" {
        check_w6_ndjson_reader(std::io::stdin().lock())
    } else {
        check_w6_ndjson_file(Path::new(&args[1]))
    };
    match res {
        Ok(rep) => {
            if json_summary {
                println!("{}", rep.to_json());
            } else {
                println!(
                    "validated Wave-6 linearizability history: {} records, {} ranges, {} linearized ops, {} cell moves, {} dedup retries, {} rejected, {} retires",
                    rep.records_parsed,
                    rep.ranges_verified,
                    rep.linearized_ops,
                    rep.cell_moves_verified,
                    rep.dedup_retries_verified,
                    rep.rejected_ops_verified,
                    rep.hfpt_retires_verified
                );
            }
        }
        Err(e) => {
            eprintln!("Wave-6 linearizability check FAILED: {e}");
            std::process::exit(1);
        }
    }
}
