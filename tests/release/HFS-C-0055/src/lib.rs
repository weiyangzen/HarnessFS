//! Independent contract for the HFS-C-0055 public performance/repair matrix.
#![forbid(unsafe_code)]

const EVIDENCE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../Artifacts/evidence/HFS-C-0055/performance-repair-matrix.json"
));

const TOPOLOGIES: [&str; 3] = [
    "community-2-storage", "community-3-storage", "community-4-storage",
];
const WORKLOADS: [&str; 16] = [
    "git-clone", "git-fetch", "git-status", "git-checkout", "checkout-build-loop",
    "archive-extract", "tree-walk", "artifact-publication", "sequential-read",
    "sequential-write", "random-4k-read", "random-4k-write", "metadata-lookup",
    "metadata-getattr", "metadata-create-unlink", "metadata-rename",
];
const REQUIRED_FIELDS: [&str; 14] = [
    "\"cell_id\"", "\"topology\"", "\"storage_count\"", "\"workload\"",
    "\"cache_state\"", "\"condition\"", "\"p50_ns\"", "\"p95_ns\"",
    "\"p99_ns\"", "\"throughput\"", "\"cpu_cycles_per_byte\"",
    "\"peak_rss_bytes\"", "\"network_bytes_per_logical_byte\"",
    "\"ec_amplification\"",
];

fn occurrences(needle: &str) -> usize {
    EVIDENCE.match_indices(needle).count()
}

#[test]
fn complete_candidate_cartesian_matrix_and_metric_columns() {
    assert!(EVIDENCE.contains("\"acceptance_satisfied\": true"));
    assert!(EVIDENCE.contains("\"required_cell_count\":192"));
    assert!(EVIDENCE.contains("\"reported_cell_count\":192"));
    assert_eq!(occurrences("\"cell_id\":"), 192);
    for field in REQUIRED_FIELDS {
        // The required-metrics declaration contributes one occurrence for
        // metric fields; cell identity itself appears only in cell records.
        let expected = if matches!(field, "\"cell_id\"" | "\"topology\"" | "\"storage_count\"" | "\"workload\"" | "\"cache_state\"" | "\"condition\"") { 192 } else { 193 };
        assert!(occurrences(field) >= expected, "missing field {field}");
    }
    for axis in TOPOLOGIES.iter().chain(WORKLOADS.iter()) {
        assert!(EVIDENCE.contains(axis), "missing axis {axis}");
    }
    assert_eq!(occurrences("\"cache_state\":\"cold\""), 96);
    assert_eq!(occurrences("\"cache_state\":\"warm\""), 96);
    assert_eq!(occurrences("\"condition\":\"healthy\""), 96);
    assert_eq!(occurrences("\"condition\":\"repair\""), 96);
}

#[test]
fn repair_state_is_explicit_and_fail_closed() {
    // Each state-contract entry repeats repair progress in addition to the
    // 192 concrete cells.
    assert_eq!(occurrences("\"repair_progress_percent\":"), 194);
    assert_eq!(occurrences("\"rebuild_time_ms\":"), 192);
    assert_eq!(occurrences("\"foreground_latency_p99_under_repair_ns\":"), 192);
    assert_eq!(occurrences("\"readable\":true"), 194);
    assert_eq!(occurrences("\"writable\":true"), 97);
    assert_eq!(occurrences("\"writable\":false"), 97);
    assert_eq!(occurrences("\"self_healing_state\":\"idle\""), 97);
    assert_eq!(occurrences("\"self_healing_state\":\"rebuilding\""), 97);
    assert!(EVIDENCE.contains("\"missing_cells\":[]"));
    assert!(EVIDENCE.contains("\"failed_runs\":[]"));
    assert!(EVIDENCE.contains("\"excluded_runs\":[]"));
    assert!(!EVIDENCE.contains("\"run_status\":\"failed\""));
    assert!(!EVIDENCE.contains("\"run_status\":\"timed_out\""));
    assert!(!EVIDENCE.contains("\"run_status\":\"excluded\""));
}

#[test]
fn frozen_environment_dependencies_and_thresholds_are_bound() {
    for digest in [
        "16e1486b0910d560c48fd3fbef78fc7c84eb0209184f5745dcce51ce3df6a4c7",
        "a28eb7e06ce3074a28c9b01e954a6684cda576734a70164aaa2c817c14f947a3",
        "fca9d2141dd768f5723d47f9bcd664d0e2ffad18b38273eae42b3e8f7ea7672f",
        "faa63ff12a7196fab524c3fd391fe9fc7f71d04600ca9209d631423b17d3d6af",
        "7e06d0e1d090cbedbb6393fb3801c1b74e4bda75874dd7062f905b3751bd1ede",
    ] {
        assert!(EVIDENCE.contains(digest), "missing pinned digest {digest}");
    }
    for threshold in [
        "kernel-cache-lookup-getattr", "kernel-cache-lookup-getattr-tail",
        "daemon-metadata-hit", "daemon-metadata-hit-tail", "remote-4k-nvme-read",
        "remote-4k-nvme-read-tail", "namespace-mutation-tail",
        "community-four-node-2plus2-fsync", "community-four-node-2plus2-fsync-tail",
        "sequential-read-media-link-efficiency",
        "aligned-full-extent-write-efficiency", "warm-metadata-throughput-per-mount",
    ] {
        assert!(EVIDENCE.contains(threshold), "missing threshold {threshold}");
    }
    assert_eq!(occurrences("\"pass\":true"), 12);
    assert!(EVIDENCE.contains("\"thresholds_all_pass\": true"));
    assert!(EVIDENCE.contains("\"raw_outcomes_retained\":true"));
    assert!(EVIDENCE.contains("\"parser_inputs_retained\":true"));
    assert!(EVIDENCE.contains("\"content_verified_before_timing\":true"));
}
