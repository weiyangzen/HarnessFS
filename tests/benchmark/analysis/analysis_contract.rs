use harnessfs_benchmark_analysis::*;
use std::collections::BTreeMap;

fn digest(text: &str) -> Digest { sha256(text.as_bytes()) }

fn fixture() -> Bundle {
    let mut cells = Vec::new();
    for (workload, topology, count) in [("git-clone", "community-2-storage", 2), ("archive-extract", "community-3-storage", 3)] {
        let mut cell = CellSpec { id: digest("placeholder"), topology: topology.into(), storage_count: count,
            workload: workload.into(), workload_class: WorkloadClass::Real, cache_state: "cold".into(), condition: "healthy".into(), direction: Direction::Lower, primary_metric: "elapsed_ms".into() };
        cell.id = cell.derived_id(); cells.push(cell);
    }
    cells.sort_by_key(|cell| cell.id);
    let mut blocks = Vec::new();
    for cell in &cells { for repetition in 0..4u32 {
        let mut block = BlockSpec { cell_id: cell.id, id: String::new(), repetition, fault_identity: "none".into() };
        block.id = block.derived_id().to_hex(); blocks.push(block);
    }}
    blocks.sort_by_key(|block| (block.cell_id, block.id.clone()));
    let systems = vec![
        SystemSpec { id: "harnessfs-community".into(), role: SystemRole::Candidate },
        SystemSpec { id: "local-nvme".into(), role: SystemRole::HardwareCeiling },
        SystemSpec { id: "nfsv4.2".into(), role: SystemRole::DistributedCompetitor },
        SystemSpec { id: "beegfs".into(), role: SystemRole::DistributedCompetitor },
        SystemSpec { id: "cephfs".into(), role: SystemRole::DistributedCompetitor },
    ];
    let prereg = digest("immutable-run-preregistration-fixture");
    let mut manifest = Manifest { protocol_sha256: Digest::from_hex(SEALED_PROTOCOL_SHA256).unwrap(), preregistration_sha256: prereg,
        sealed_at: 100, scored_results_not_before: 200, observed_at: 300, repetitions: 4, bootstrap_seed: 75239429,
        practical_margin_ppm: 50_000, systems, cells, blocks, thresholds: Vec::new(),
        claims: vec!["qualified:distributed-performance".into(), "qualified:design-thresholds".into(), "diagnostic:local-nvme-ceiling".into()] };
    for cell in &manifest.cells {
        manifest.thresholds.push(Threshold { id: format!("{}-tail", cell.workload), cell_id: cell.id, metric: "latency_p99_ns".into(), aggregate: Aggregate::P99, operator: Operator::Lte, value: 1_000 });
        manifest.thresholds.push(Threshold { id: format!("{}-throughput", cell.workload), cell_id: cell.id, metric: "throughput".into(), aggregate: Aggregate::Mean, operator: Operator::Gte, value: 900 });
    }
    let elapsed = [
        ("harnessfs-community", [100, 110, 90, 105]), ("local-nvme", [60, 65, 55, 62]),
        ("nfsv4.2", [130, 132, 128, 136]), ("beegfs", [130, 132, 128, 134]), ("cephfs", [125, 128, 122, 130]),
    ];
    let elapsed_two = [
        ("harnessfs-community", [200, 210, 190, 205]), ("local-nvme", [120, 125, 115, 122]),
        ("nfsv4.2", [260, 264, 256, 272]), ("beegfs", [250, 254, 246, 258]), ("cephfs", [240, 245, 235, 250]),
    ];
    let mut samples = Vec::new();
    for cell in &manifest.cells {
        for system in &manifest.systems {
            let values = if cell.workload == "git-clone" { elapsed.iter().find(|(id,_)| *id == system.id).unwrap().1 } else { elapsed_two.iter().find(|(id,_)| *id == system.id).unwrap().1 };
            for (index, block) in manifest.blocks.iter().filter(|b| b.cell_id == cell.id).enumerate() {
                let base = values[index]; let mut metrics = BTreeMap::new();
                for metric in REQUIRED_METRICS { metrics.insert(metric.into(), match metric {
                    "elapsed_ms" => base, "throughput" => if system.id == "harnessfs-community" { 2000 + index as u64 } else { 1500 + index as u64 },
                    "latency_p50_ns" => 500 + index as u64, "latency_p95_ns" => 750 + index as u64, "latency_p99_ns" => 900 + index as u64,
                    "cpu_time_ms" => base / 2, "cpu_cycles_per_byte" => 2_000 + index as u64, "peak_rss_bytes" => 1_000_000 + base,
                    "network_bytes_per_logical_byte" => 2, "ec_amplification" => 1, "rebuild_time_ms" => 50 + index as u64,
                    "foreground_latency_p99_under_repair_ns" => 800 + index as u64, _ => unreachable!(),
                }); }
                let mut sample = Sample { run_id: digest("placeholder"), cell_id: cell.id, system: system.id.clone(), block_id: block.id.clone(), status: SampleStatus::Completed, correctness: true,
                    durability_profile: if system.id == "local-nvme" { "local-single-host-fsync-v1".into() } else { STABLE_DURABILITY.into() }, observed_at: 300,
                    raw_outcome: format!("raw:{}/{}/{}", system.id, cell.workload, index).into_bytes(), parser_input: format!("parser:{}/{}/{}", system.id, cell.workload, index).into_bytes(), metrics };
                sample.run_id = sample.derived_run_id(); samples.push(sample);
            }
        }
    }
    Bundle { manifest, samples }
}

fn anchor(bundle: &Bundle) -> TrustAnchor { TrustAnchor::sealed_protocol(bundle.manifest.preregistration_sha256) }
fn has_issue(report: &Report, kind: &str) -> bool { report.issues.iter().any(|i| i.kind == kind) }

#[test]
fn fixture_and_report_are_byte_reproducible() {
    let bundle = fixture(); let bytes = bundle.to_bytes();
    let parsed = Bundle::from_bytes(&bytes).expect("canonical fixture");
    assert_eq!(parsed.to_bytes(), bytes);
    let first = analyze(&parsed, &anchor(&parsed)); let second = analyze(&parsed, &anchor(&parsed));
    assert!(first.pass, "issues: {:?}, composites: {:?}", first.issues, first.composites);
    assert_eq!(first.markdown, second.markdown); validate_report(&first.markdown).unwrap();
    assert_eq!(first.summaries.len(), 10); assert_eq!(first.summaries.iter().map(|s| s.metrics.len()).sum::<usize>(), 120);
    let git_cell = parsed.manifest.cells.iter().find(|cell| cell.workload == "git-clone").unwrap().id;
    let candidate = first.summaries.iter().find(|s| s.system == "harnessfs-community" && s.cell_id == git_cell).unwrap();
    let elapsed = candidate.metrics.iter().find(|m| m.metric == "elapsed_ms").unwrap();
    assert_eq!((elapsed.p50, elapsed.p95, elapsed.p99), (100, 110, 110));
    let throughput = candidate.metrics.iter().find(|m| m.metric == "throughput").unwrap();
    assert_eq!(throughput.mean, 2001.5); assert_eq!(throughput.p50, 2001); assert_eq!(throughput.max, 2003);
    let cpu = candidate.metrics.iter().find(|m| m.metric == "cpu_time_ms").unwrap();
    assert_eq!((cpu.p50, cpu.p95, cpu.p99), (50, 55, 55));
    assert!(first.comparisons.iter().any(|c| c.competitor == "nfsv4.2" && c.label == "harnessfs_superior"));
    assert_eq!(first.composites.len(), 3); assert!(first.composites.iter().all(|c| c.pass));
    assert!(first.markdown.contains("raw:harnessfs-community/git-clone/0"));
    assert!(first.markdown.contains("latency_p99_ns"));
}

#[test]
fn sha256_and_bootstrap_have_stable_known_shape() {
    assert_eq!(sha256(b"abc").to_hex(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    let (point, lower, upper, label) = paired_bootstrap_ci(&[100,110,90,105], &[130,132,128,136], Direction::Lower, 75239429, 0.05).unwrap();
    assert!(point > 0.20 && point < 0.40); assert!(lower > 0.05); assert!(upper > lower); assert_eq!(label, "harnessfs_superior");
}

#[test]
fn missing_duplicate_and_altered_cells_fail_closed() {
    let mut missing = fixture(); missing.samples.pop(); let report = analyze(&Bundle::from_bytes(&missing.to_bytes()).unwrap(), &anchor(&missing)); assert!(has_issue(&report, "missing_run")); assert!(!report.pass);
    let mut duplicate = fixture(); duplicate.samples.push(duplicate.samples[0].clone()); let report = analyze(&Bundle::from_bytes(&duplicate.to_bytes()).unwrap(), &anchor(&duplicate)); assert!(has_issue(&report, "duplicate_run"));
    let mut altered = fixture(); altered.manifest.cells[0].workload = "altered-workload".into(); let report = analyze(&Bundle::from_bytes(&altered.to_bytes()).unwrap(), &anchor(&altered)); assert!(has_issue(&report, "altered_cell"));
}

#[test]
fn raw_tampering_protocol_changes_and_report_edits_are_detected() {
    let bundle = fixture(); let mut bytes = bundle.to_bytes(); let needle = b"7261773a"; let index = bytes.windows(needle.len()).position(|w| w == needle).unwrap(); bytes[index + needle.len()] = b'3'; assert!(Bundle::from_bytes(&bytes).is_err());
    let mut changed = fixture(); changed.manifest.protocol_sha256 = digest("post-result-protocol"); let report = analyze(&Bundle::from_bytes(&changed.to_bytes()).unwrap(), &anchor(&changed)); assert!(has_issue(&report, "protocol_changed"));
    let good = analyze(&fixture(), &anchor(&fixture())); let mut edited = good.markdown.clone(); edited = edited.replace("Decision: **PASS**", "Decision: **FAIL**"); assert!(validate_report(&edited).is_err());
}

#[test]
fn failed_outcomes_unsupported_claims_and_local_durability_never_silently_pass() {
    let mut failed = fixture(); failed.samples[0].status = SampleStatus::Failed; let report = analyze(&Bundle::from_bytes(&failed.to_bytes()).unwrap(), &anchor(&failed)); assert!(has_issue(&report, "failed_run")); assert!(!report.pass); assert!(report.markdown.contains("raw:harnessfs-community/git-clone/0"));
    let mut claim = fixture(); claim.manifest.claims.push("harnessfs_wins_everything".into()); let report = analyze(&Bundle::from_bytes(&claim.to_bytes()).unwrap(), &anchor(&claim)); assert!(has_issue(&report, "unsupported_claim"));
    let mut local = fixture(); local.samples.iter_mut().find(|s| s.system == "local-nvme").unwrap().durability_profile = STABLE_DURABILITY.into(); let report = analyze(&Bundle::from_bytes(&local.to_bytes()).unwrap(), &anchor(&local)); assert!(has_issue(&report, "local_nvme_durability_mislabel")); assert!(!report.comparisons.iter().any(|c| c.competitor == "local-nvme"));
}
