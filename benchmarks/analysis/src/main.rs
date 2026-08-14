use harnessfs_benchmark_analysis::{analyze, Bundle, Digest, TrustAnchor, validate_report};
use std::env;
use std::fs;
use std::process::ExitCode;

fn usage() {
    eprintln!("usage: harnessfs-benchmark-analysis <render|verify> BUNDLE PROTOCOL_FILE PREREGISTRATION_FILE REPORT");
}

fn digest_file(path: &str) -> Result<Digest, String> {
    let bytes = fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
    Ok(harnessfs_benchmark_analysis::sha256(&bytes))
}

fn run(args: &[String]) -> Result<(), String> {
    if args.len() != 6 || (args[1] != "render" && args[1] != "verify") { usage(); return Err("invalid arguments".into()); }
    let bytes = fs::read(&args[2]).map_err(|e| format!("read bundle: {e}"))?;
    let bundle = Bundle::from_bytes(&bytes).map_err(|e| format!("parse bundle: {e}"))?;
    let protocol = digest_file(&args[3])?;
    let preregistration = digest_file(&args[4])?;
    let anchor = TrustAnchor::sealed_protocol(preregistration);
    if protocol != anchor.protocol_sha256 { return Err(format!("protocol digest {} is not the sealed digest {}", protocol, anchor.protocol_sha256)); }
    if bundle.manifest.protocol_sha256 != protocol || bundle.manifest.preregistration_sha256 != preregistration { return Err("bundle is not bound to the supplied immutable inputs".into()); }
    let report = analyze(&bundle, &anchor);
    if args[1] == "render" {
        fs::write(&args[5], &report.markdown).map_err(|e| format!("write report: {e}"))?;
        if !report.pass { return Err("evidence is complete enough to report but the release oracle failed".into()); }
    } else {
        let expected = fs::read_to_string(&args[5]).map_err(|e| format!("read report: {e}"))?;
        validate_report(&expected).map_err(|e| format!("report validation: {e}"))?;
        if expected != report.markdown { return Err("report bytes do not reproduce from the evidence bundle".into()); }
        if !report.pass { return Err("evidence is reproducible but the release oracle failed".into()); }
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args().collect();
    match run(&args) { Ok(()) => ExitCode::SUCCESS, Err(error) => { eprintln!("{error}"); ExitCode::from(2) } }
}
