use std::process::Command;

#[test]
fn authoritative_publication_cutpoints_and_trace_replay_pass() {
    let output = Command::new(env!("CARGO_BIN_EXE_publication-crash-matrix"))
        .output()
        .expect("publication-crash-matrix binary starts");
    assert!(
        output.status.success(),
        "publication-crash-matrix failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("validated 6 authoritative model/publication crash-fencing cutpoints"),
        "unexpected output: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn invalid_cli_argument_exits_nonzero() {
    let output = Command::new(env!("CARGO_BIN_EXE_publication-crash-matrix"))
        .arg("--bogus")
        .output()
        .expect("binary starts");
    assert!(!output.status.success());
}
