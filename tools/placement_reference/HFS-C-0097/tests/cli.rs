use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn invoke(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_planner-reference"))
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("LC_ALL", "C")
        .env("SOURCE_DATE_EPOCH", "0")
        .env("TZ", "UTC")
        .args(arguments)
        .output()
        .expect("planner-reference must execute")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("profile output must be UTF-8")
}

fn assert_no_authority(text: &str) {
    let authority = text
        .split("\"authorizations\"")
        .nth(1)
        .expect("canonical output must include authorizations");
    assert!(!authority.contains("true"), "{authority}");
    for label in [
        "device_formatting",
        "ha",
        "membership",
        "placement",
        "repair",
        "runtime_support",
        "service",
    ] {
        assert!(authority.contains(&format!("\"{label}\": false")));
    }
}

#[test]
fn community_boundaries_emit_runtime_certifiable_geometry() {
    let cases: &[(&[&str], &str)] = &[
        (&["--nodes", "2", "--raw-tb", "4", "--policy", "raid5"], "REP2"),
        (&["--nodes", "3", "--raw-tb", "6", "--policy", "raid6"], "REP3"),
        (&["--nodes", "4", "--node-tb", "2,2,2,8", "--policy", "raid5"], "3+1"),
    ];
    for (arguments, geometry) in cases {
        let output = invoke(arguments);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let text = stdout(&output);
        assert!(text.contains("\"status\": \"validated\""));
        assert!(text.contains("\"calculation_only\": false"));
        assert!(text.contains("\"runtime_validated\": true"));
        assert!(text.contains(&format!("\"cold\": \"{geometry}\"")));
        assert_no_authority(&text);
    }
}

#[test]
fn every_sampled_post_community_topology_is_calculation_only_and_deterministic() {
    for nodes in [5, 6, 7, 8, 9, 64, 1000] {
        for policy in ["raid5", "raid6"] {
            let node_text = nodes.to_string();
            let arguments = ["--nodes", &node_text, "--per-node-tb", "1", "--policy", policy];
            let first = invoke(&arguments);
            let second = invoke(&arguments);
            assert!(first.status.success());
            assert_eq!(first.stdout, second.stdout);
            let text = stdout(&first);
            assert!(text.contains("\"status\": \"validated\""));
            assert!(text.contains("\"calculation_only\": true"));
            assert!(text.contains("\"runtime_validated\": false"));
            assert_no_authority(&text);
        }
    }
}

#[test]
fn malformed_and_ambiguous_differentials_fail_closed() {
    let fixture_root = repository_root().join("tests/fixtures/placement_reference/HFS-C-0097");
    for fixture in ["duplicate-key.json", "ambiguous-trailing.json"] {
        let path = fixture_root.join(fixture);
        let output = invoke(&[
            "--nodes", "4", "--raw-tb", "8", "--policy", "raid5",
            "--differential-json", path.to_str().unwrap(),
        ]);
        assert_eq!(output.status.code(), Some(2));
        let text = stdout(&output);
        assert!(text.contains("\"status\": \"rejected\""));
        assert!(text.contains("\"calculation_only\": true"));
        assert!(text.contains("\"runtime_validated\": false"));
        assert!(text.contains("\"differential_validated\": false"));
        assert!(text.contains("\"geometry\": null"));
        assert_no_authority(&text);
    }
}

#[test]
fn mutated_frozen_blob_fails_before_differential_execution() {
    let planner = repository_root().join("tools/hfs_plan.py");
    let mut bytes = fs::read(&planner).unwrap();
    bytes.push(b'\n');
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let changed = std::env::temp_dir().join(format!("hfs-c-0097-{}-{nonce}.py", std::process::id()));
    fs::write(&changed, bytes).unwrap();
    let output = invoke(&[
        "--nodes", "4", "--raw-tb", "8", "--policy", "raid5",
        "--planner", changed.to_str().unwrap(),
    ]);
    fs::remove_file(&changed).unwrap();
    assert_eq!(output.status.code(), Some(2));
    let text = stdout(&output);
    assert!(text.contains("\"reason\": \"frozen_blob_mismatch\""));
    assert!(text.contains("\"python_blobs_verified\": false"));
    assert!(text.contains("\"calculation_only\": true"));
    assert!(text.contains("\"runtime_validated\": false"));
    assert_no_authority(&text);
}
