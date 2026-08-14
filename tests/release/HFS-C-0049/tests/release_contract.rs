use std::process::Command;

const EVIDENCE: &str = include_str!(
    "../../../../Artifacts/evidence/HFS-C-0049/release-evidence.v1.json"
);

#[test]
fn release_oracle_reports_the_frozen_matrix_cardinality() {
    let output = Command::new(env!("CARGO_BIN_EXE_one-node-raid5-service-ha"))
        .output()
        .expect("the service-HA release oracle starts");
    assert!(
        output.status.success(),
        "oracle failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "validated 3 service-HA topologies, 9 single-storage failures, 11 survivor partitions, 27 frozen publications, 9 repairs, and explicit 2/2 exclusion"
    );
}

#[test]
fn release_manifest_binds_the_authority_matrix_and_dependency_pins() {
    for required in [
        "hfs-community-75239429-a70d-41a7-b15d-65748cde63ef",
        "282a9511f5ccf39d2e5ab577d6d9ec7bdd254f09b21519eeb831b248bc6c518c",
        "two-storage-plus-independent-witness",
        "three-storage-three-voter",
        "four-storage-three-voter",
        "2/2 without an independent witness is CP non-HA",
        "f538ae0b3db1b13ce108890bbb9986c5dce5b1ae8729c089cc485a5774efd713",
        "56ebc3bf61474a0123de9bc37fdcd963b15846b30486f2153b48f5a7fbca7934",
        "443fafd8fe263a2caec8a78508253fa5f703ba2428bef5c9a4c7c82811db7123",
        "rust.publication_crash_matrix",
        "cpp.distributed_repair_conformance",
    ] {
        assert!(
            EVIDENCE.contains(required),
            "release evidence is missing authority-bound field: {required}"
        );
    }
}
