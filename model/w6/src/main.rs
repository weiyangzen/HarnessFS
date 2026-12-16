#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use harnessfs_model_w6::checker::{run_all_invariants, run_mutation_suite, validate_certificate_json};
use harnessfs_model_w6::trace::{verify_trace_file, verify_trace_reader};

fn usage() -> ! {
    eprintln!("usage: hfs_model_w6_checker --emit-certificate PATH | --validate-certificate PATH | --check-mutations [--counterexample-dir DIR] | --verify-trace PATH|- [--json-summary]");
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() { usage(); }
    match args[0].as_str() {
        "--emit-certificate" if args.len() == 2 => {
            let cert = run_all_invariants().unwrap_or_else(|e| { eprintln!("model/w6 failed: {e}"); std::process::exit(1); });
            let json = cert.to_pretty_json();
            if let Err(e) = validate_certificate_json(&json) { eprintln!("self-validation failed: {e}"); std::process::exit(1); }
            if args[1] == "-" { print!("{json}"); return; }
            if let Some(p) = Path::new(&args[1]).parent() { if !p.as_os_str().is_empty() { let _ = fs::create_dir_all(p); } }
            fs::write(&args[1], &json).unwrap_or_else(|e| { eprintln!("write {}: {e}", args[1]); std::process::exit(1); });
            println!("emitted {} (12 invariants PASS, {} explored_states, {} transitions_checked, 0 violations)",
                args[1], cert.total_explored_states, cert.total_transitions_checked);
        }
        "--validate-certificate" if args.len() == 2 => {
            let raw = fs::read_to_string(&args[1]).unwrap_or_else(|e| { eprintln!("read {}: {e}", args[1]); std::process::exit(1); });
            match validate_certificate_json(&raw) {
                Ok(st) => println!("validated {}: 12/12 PASS, {st} total explored_states", args[1]),
                Err(e) => { eprintln!("certificate validation failed: {e}"); std::process::exit(1); }
            }
        }
        "--check-mutations" if args.len() == 1 || (args.len() == 3 && args[1] == "--counterexample-dir") => {
            let dir = (args.len() == 3).then(|| Path::new(args[2].as_str()));
            match run_mutation_suite(dir) {
                Ok(out) => println!("mutation suite PASS: {}/12 invariants emitted reproducible NDJSON counterexamples ({} total steps)",
                    out.len(), out.iter().map(|o| o.trace_steps).sum::<usize>()),
                Err(e) => { eprintln!("mutation suite FAILED: {e}"); std::process::exit(1); }
            }
        }
        "--verify-trace" if args.len() == 2 || (args.len() == 3 && args[2] == "--json-summary") => {
            let res = if args[1] == "-" { verify_trace_reader(std::io::stdin().lock()) } else { verify_trace_file(Path::new(&args[1])) };
            match res {
                Ok(s) if args.len() == 3 => println!("{}", s.to_json()),
                Ok(s) => println!("verified Wave-6 NDJSON trace: {} events, {}/12 invariants covered", s.events_verified, s.invariants_covered.len()),
                Err(e) => { eprintln!("Wave-6 trace conformance FAILED: {e}"); std::process::exit(1); }
            }
        }
        _ => usage(),
    }
}
