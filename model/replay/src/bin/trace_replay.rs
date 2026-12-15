#![forbid(unsafe_code)]

use std::path::Path;

use harnessfs_model_replay::ndjson::{replay_ndjson_file, replay_ndjson_reader};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut trace_path: Option<String> = None;
    let mut json_summary = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--trace" if i + 1 < args.len() => {
                trace_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--json-summary" => {
                json_summary = true;
                i += 1;
            }
            _ => {
                eprintln!("usage: hfs_model_trace_replay --trace <PATH|-> [--json-summary]");
                std::process::exit(2);
            }
        }
    }

    let Some(path) = trace_path else {
        eprintln!("usage: hfs_model_trace_replay --trace <PATH|-> [--json-summary]");
        std::process::exit(2);
    };

    let res = if path == "-" {
        replay_ndjson_reader(std::io::stdin().lock())
    } else {
        replay_ndjson_file(Path::new(&path))
    };

    match res {
        Ok(summary) => {
            if json_summary {
                println!("{}", summary.to_json());
            } else {
                println!(
                    "replayed {} events (wal={}, format_v2={}, core={}, namespace={}, publication={}, session={}, rejections={})",
                    summary.events_total,
                    summary.wal_events,
                    summary.format_v2_events,
                    summary.core_events,
                    summary.namespace_events,
                    summary.publication_events,
                    summary.session_events,
                    summary.rejections_verified
                );
            }
        }
        Err(err) => {
            eprintln!("model trace replay failed: {err}");
            std::process::exit(1);
        }
    }
}
