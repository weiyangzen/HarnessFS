use std::fs;
use std::path::PathBuf;

use harnessfs_namespace_linearizability::{check_directory, check_history};

fn histories() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("histories")
}

fn fixture(name: &str) -> String {
    fs::read_to_string(histories().join(name)).expect("history fixture")
}

#[test]
fn complete_namespace_corpus_is_accepted() {
    let report = check_directory(histories()).expect("complete corpus");
    assert_eq!(report.histories.len(), 4);
    for history in &report.histories {
        assert!(history.attempts > 0);
        assert_eq!(history.logical_requests, 7);
        assert!(history.coverage.successful);
        assert!(history.coverage.failed);
        assert!(history.coverage.concurrent);
        assert!(history.coverage.retry_after_lost_reply);
        assert!(history.coverage.election);
        assert!(history.coverage.partition);
    }
    let committed_report = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../Artifacts/evidence/HFS-C-0048/independent-linearizability-report.json"),
    )
    .expect("committed checker report");
    assert_eq!(format!("{}\n", report.to_json()), committed_report);
}

#[test]
fn impossible_final_namespace_is_rejected() {
    let invalid = fixture("create.history").replace(
        "final path=/race inode=12",
        "final path=/race inode=13",
    );
    assert!(check_history(&invalid)
        .expect_err("no legal order produces inode 13")
        .to_string()
        .contains("no legal real-time namespace linearization"));
}

#[test]
fn retry_must_match_the_lost_request_exactly() {
    let invalid = fixture("rename.history").replace(
        "call=rename-retry request=rename-5 kind=rename path=/lost-source target=/lost-dest",
        "call=rename-retry request=rename-5 kind=rename path=/lost-source target=/different-dest",
    );
    assert!(check_history(&invalid)
        .expect_err("changed retry arguments")
        .to_string()
        .contains("invalid request retry sequence"));
}

#[test]
fn minority_and_election_attempts_cannot_mutate() {
    let invalid = fixture("unlink.history").replace(
        "result=unavailable phase=minority",
        "result=ok phase=minority",
    );
    assert!(check_history(&invalid)
        .expect_err("minority mutation")
        .to_string()
        .contains("phase/result mismatch"));

    let outside = fixture("link.history").replace("invoke=16 respond=17", "invoke=14 respond=17");
    assert!(check_history(&outside)
        .expect_err("operation begins before election")
        .to_string()
        .contains("election attempt is outside election"));
}

#[test]
fn required_case_coverage_is_fail_closed() {
    let invalid = fixture("create.history")
        .replace(
        "op call=create-failed request=create-2 kind=create path=/existing target=- inode=11 invoke=3 respond=4 result=exists phase=steady retry=false\n",
        "",
        )
        .replace(
            "op call=create-concurrent-b request=create-4 kind=create path=/race target=- inode=13 invoke=6 respond=8 result=exists phase=steady retry=false\n",
            "",
        );
    assert!(check_history(&invalid)
        .expect_err("semantic failure coverage removed")
        .to_string()
        .contains("lacks required coverage"));
}

#[test]
fn unknown_fields_and_duplicate_calls_are_rejected() {
    let unknown = fixture("unlink.history").replace(
        "retry=false\n",
        "retry=false trusted=true\n",
    );
    assert!(check_history(&unknown)
        .expect_err("unknown producer assertion")
        .to_string()
        .contains("unknown fields"));

    let duplicate = fixture("link.history").replace("call=link-failed", "call=link-success");
    assert!(check_history(&duplicate)
        .expect_err("duplicate call id")
        .to_string()
        .contains("duplicate call id"));
}
