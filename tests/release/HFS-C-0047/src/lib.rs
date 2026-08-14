//! Contract checks for the publication crash/power-cut release evidence.

#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    const MANIFEST_PATH: &str =
        "Artifacts/evidence/HFS-C-0047/publication-crash-power-cut.v1.json";

    const PINNED_FILES: [(&str, &str); 8] = [
        (
            "Artifacts/evidence/HFS-C-0020/acceptance.yaml",
            "46dee909c4bc2b47c4e6cf4c0779af7fd7cacc4688ef4994fa1a4b0f6445ac74",
        ),
        (
            "Artifacts/evidence/HFS-C-0040/acceptance.yaml",
            "443fafd8fe263a2caec8a78508253fa5f703ba2428bef5c9a4c7c82811db7123",
        ),
        (
            "tests/fault/publication/Cargo.toml",
            "ed0013412402281b51e28131f121608e6591a2a66ff87430a8cc33e3fff7fee6",
        ),
        (
            "tests/fault/publication/Cargo.lock",
            "60461d5b233ce692f37ff78c3ab6aa856feeb1645e23f549e2fa9bd82b990b9c",
        ),
        (
            "tests/fault/publication/hfs-module.cmake",
            "ef562976b70220b345b231862250df3612820f45df954246f09f6f31c7cfb883",
        ),
        (
            "tests/fault/publication/src/lib.rs",
            "f3fd4ed20bc87c4e72a76aaefe969d4ad515ca9386927969d9e2b944d268fe6a",
        ),
        (
            "tests/fault/publication/src/main.rs",
            "39345a093ea9c0875811d848128623dfc0aae583d91bd021a82bd489203401f7",
        ),
        (
            "tests/fault/publication/tests/crash_matrix.rs",
            "66f954945ab470ed080cd76ea864eb744dafb5d42178ed1eccb4feba348ba0ed",
        ),
    ];

    const PUBLICATION_BOUNDARIES: [(&str, &str); 6] = [
        ("old-root-committed", "old"),
        ("candidate-staged", "old"),
        ("first-receipt-durable", "old"),
        ("all-receipts-durable", "old"),
        ("new-root-committed-reply-lost", "new"),
        ("new-root-committed-reply-delivered", "new"),
    ];

    const CHECKPOINT_BOUNDARIES: [&str; 6] = [
        "wal-only",
        "temporary-durable",
        "checkpoint-covered-wal",
        "checkpoint-reset-wal",
        "post-checkpoint-wal",
        "post-checkpoint-torn-wal",
    ];

    const CLEANER_BOUNDARIES: [&str; 11] = [
        "before-intent",
        "intent-durable",
        "record-copied",
        "target-sealed",
        "locators-committed",
        "reclamation-authorized",
        "source-retired",
        "source-forgotten",
        "source-unlinked",
        "intent-cleared",
        "after-complete",
    ];

    fn repository_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .expect("release-evidence crate remains below tests/release")
            .to_path_buf()
    }

    fn read(path: &str) -> String {
        fs::read_to_string(repository_root().join(path))
            .unwrap_or_else(|error| panic!("read {path}: {error}"))
    }

    fn occurrences(haystack: &str, needle: &str) -> usize {
        haystack.match_indices(needle).count()
    }

    fn assert_once(haystack: &str, needle: &str) {
        assert_eq!(
            occurrences(haystack, needle),
            1,
            "release evidence must contain exactly one {needle:?}"
        );
    }

    fn sha256(path: &Path) -> String {
        let output = Command::new("sha256sum")
            .arg("--")
            .arg(path)
            .output()
            .unwrap_or_else(|error| panic!("launch sha256sum for {}: {error}", path.display()));
        assert!(
            output.status.success(),
            "sha256sum failed for {}: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .expect("sha256sum output is UTF-8")
            .split_whitespace()
            .next()
            .expect("sha256sum emits a digest")
            .to_string()
    }

    #[test]
    fn manifest_identity_and_gate_are_exact() {
        let manifest = read(MANIFEST_PATH);
        assert!(manifest.starts_with("{\n") && manifest.ends_with("}\n"));
        for required in [
            "\"schema\": \"harnessfs.release-evidence.publication.v1\"",
            "\"schema_version\": 1",
            "\"item_id\": \"HFS-C-0047\"",
            "\"claim_id\": \"hfs-c-0047-1786460525-2daadc1a88\"",
            "\"blueprint_generation\": 10",
            "\"evidence_decision\": \"satisfied\"",
            "\"reference\": \"Design section 12.1 gate 2\"",
            "\"profile\": \"fault\"",
            "\"test_name\": \"rust.publication_crash_matrix\"",
            "\"required_selected_test_count\": 1",
            "\"required_exit_code\": 0",
            "\"required_stdout\": \"validated 396 exhaustive bounded crash/restart cases\"",
        ] {
            assert_once(&manifest, required);
        }
        for argument in [
            "\"ctest\"",
            "\"--test-dir\"",
            "\"<fresh-build-root>/rust-unit/tree\"",
            "\"--output-on-failure\"",
            "\"-R\"",
            "\"^rust\\\\.publication_crash_matrix$\"",
        ] {
            assert_once(&manifest, argument);
        }
        for environment in [
            "\"CARGO_NET_OFFLINE\": \"true\"",
            "\"LC_ALL\": \"C\"",
            "\"SOURCE_DATE_EPOCH\": \"0\"",
            "\"TZ\": \"UTC\"",
        ] {
            assert_once(&manifest, environment);
        }
    }

    #[test]
    fn manifest_enumerates_the_complete_cartesian_matrix() {
        let manifest = read(MANIFEST_PATH);
        assert_once(&manifest, "\"publication_cut_count\": 6");
        assert_once(&manifest, "\"checkpoint_cut_count\": 6");
        assert_once(&manifest, "\"cleaner_cut_count\": 11");
        assert_once(&manifest, "\"total_cells\": 396");
        assert_once(&manifest, "\"completeness_equation\": \"6 * 6 * 11 = 396\"");

        for (boundary, generation) in PUBLICATION_BOUNDARIES {
            assert_once(&manifest, &format!("\"name\": \"{boundary}\""));
            let complete_mapping = format!(
                "\"name\": \"{boundary}\", \"durable_state\":"
            );
            assert_once(&manifest, &complete_mapping);
            let line = manifest
                .lines()
                .find(|line| line.contains(&complete_mapping))
                .expect("publication mapping exists");
            assert!(
                line.contains(&format!("\"recovered_generation\": \"{generation}\"")),
                "{boundary} must recover {generation}"
            );
        }
        for boundary in CHECKPOINT_BOUNDARIES {
            assert_once(&manifest, &format!("\"{boundary}\""));
        }
        for boundary in CLEANER_BOUNDARIES {
            assert_once(&manifest, &format!("\"{boundary}\""));
        }
        assert_eq!(
            PUBLICATION_BOUNDARIES.len()
                * CHECKPOINT_BOUNDARIES.len()
                * CLEANER_BOUNDARIES.len(),
            396
        );
    }

    #[test]
    fn all_dependency_and_fault_inputs_match_their_pins() {
        let manifest = read(MANIFEST_PATH);
        let root = repository_root();
        for (path, expected_digest) in PINNED_FILES {
            assert_once(&manifest, &format!("\"path\": \"{path}\""));
            assert_once(&manifest, &format!("\"sha256\": \"{expected_digest}\""));
            assert_eq!(
                sha256(&root.join(path)),
                expected_digest,
                "release input drifted: {path}"
            );
        }
    }

    #[test]
    fn accepted_dependency_proves_the_declared_recovery_oracle() {
        let dependency = read("Artifacts/evidence/HFS-C-0020/acceptance.yaml");
        for required in [
            "\"item_id\": \"HFS-C-0020\"",
            "\"acceptance_satisfied\": true",
            "\"acceptance_decision\": \"accepted\"",
            "every recovered visible file is exactly an old or new committed version",
            "all 396 Cartesian-product cells",
            "one fresh state directory and a separately spawned crashing worker per cell",
            "never a torn, mixed, poison, or superseded payload",
        ] {
            assert!(dependency.contains(required), "dependency lacks {required:?}");
        }

        let integrated = read("Artifacts/evidence/HFS-C-0040/acceptance.yaml");
        for required in [
            "\"item_id\": \"HFS-C-0040\"",
            "\"acceptance_satisfied\": true",
            "\"acceptance_decision\": \"accepted\"",
            "\"profile\": \"fault\"",
            "covering all 396 publication/checkpoint/cleaner crash cells",
        ] {
            assert!(integrated.contains(required), "integrated evidence lacks {required:?}");
        }
    }
}
