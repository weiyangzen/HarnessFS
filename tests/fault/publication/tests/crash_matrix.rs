use std::process::Command;

#[test]
fn every_bounded_crash_restart_case_recovers_one_committed_version() {
    let output = Command::new(env!("CARGO_BIN_EXE_publication-crash-matrix"))
        .output()
        .expect("the crash-matrix process starts");
    assert!(
        output.status.success(),
        "matrix failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "validated 396 exhaustive bounded crash/restart cases"
    );
}
