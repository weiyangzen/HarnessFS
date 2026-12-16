use harnessfs_benchmark_workloads::{
    inventory, sha256, validate_inventory, WorkloadError, WorkloadKind,
};
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn inventory_is_exact_complete_and_process_argv_only() {
    let workloads = inventory();
    validate_inventory(&workloads).unwrap();
    let expected: BTreeSet<_> = [
        "git-clone", "git-fetch", "git-status", "git-checkout", "checkout-build-loop",
        "archive-extract", "tree-walk", "artifact-publication", "sequential-read",
        "sequential-write", "random-4k-read", "random-4k-write", "metadata-lookup",
        "metadata-getattr", "metadata-create-unlink", "metadata-rename",
    ].into_iter().collect();
    assert_eq!(workloads.iter().map(|workload| workload.id).collect::<BTreeSet<_>>(), expected);
    assert_eq!(workloads.iter().filter(|workload| workload.kind == WorkloadKind::Real).count(), 8);
    assert_eq!(workloads.iter().filter(|workload| workload.kind == WorkloadKind::Macro).count(), 4);
    assert_eq!(workloads.iter().filter(|workload| workload.kind == WorkloadKind::Micro).count(), 4);
    for workload in &workloads {
        assert!(!matches!(workload.command.program, "/bin/sh" | "/usr/bin/sh" | "sh"));
        assert!(!workload.command.program.contains('{') && !workload.command.program.contains('}'));
        assert!(!workload.command.arguments.is_empty());
        for arg in workload.command.arguments {
            assert!(!arg.contains("{adapter}") && !arg.contains("{io-tool}") && !arg.contains("{metadata-tool}"));
        }
    }

    for direct in ["1", "0"] {
        let bindings = BTreeMap::from([
            ("dataset", "/mnt/bench/dataset"),
            ("work", "/mnt/bench/work"),
            ("build", "/mnt/bench/build"),
            ("revision", "0123456789abcdef0123456789abcdef01234567"),
            ("bytes", "1048576"),
            ("direct", direct),
        ]);
        for workload in &workloads {
            let argv = workload.resolve_argv(&bindings).unwrap();
            assert!(argv.len() >= 2);
            assert!(argv.iter().all(|a| !a.is_empty() && !a.contains('{') && !a.contains('}')));
        }
    }

    let empty_bindings = BTreeMap::new();
    assert!(matches!(
        workloads[0].resolve_argv(&empty_bindings),
        Err(WorkloadError::UnresolvedToken { .. })
    ));
}

#[test]
fn every_workload_verifies_content_and_rejects_corruption() {
    let content = b"canonical fixture tree, trace, or byte stream\n";
    let expected = sha256(content);
    for workload in inventory() {
        let verified = workload.verify_output(content, expected).unwrap();
        assert_eq!(verified.workload_id(), workload.id);
        assert_eq!(verified.expected(), verified.observed());
        assert!(workload.verify_output(b"corrupted", expected).is_err());
        assert!(workload.verify_output(b"", expected).is_err());
    }
    assert_eq!(sha256(b"abc").to_hex(),
               "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}
