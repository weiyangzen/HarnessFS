mod hash;
mod json;

use hash::{hex, sha256};
use json::Json;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const PROTOCOL_SEAL: &str = "16e1486b0910d560c48fd3fbef78fc7c84eb0209184f5745dcce51ce3df6a4c7";
const SYSTEMS: [&str; 5] = [
    "harnessfs-community",
    "local-nvme",
    "nfsv4.2",
    "beegfs",
    "cephfs",
];
const TOPOLOGIES: [(&str, i64); 3] = [
    ("community-2-storage", 2),
    ("community-3-storage", 3),
    ("community-4-storage", 4),
];
const WORKLOADS: [&str; 16] = [
    "git-clone",
    "git-fetch",
    "git-status",
    "git-checkout",
    "checkout-build-loop",
    "archive-extract",
    "tree-walk",
    "artifact-publication",
    "sequential-read",
    "sequential-write",
    "random-4k-read",
    "random-4k-write",
    "metadata-lookup",
    "metadata-getattr",
    "metadata-create-unlink",
    "metadata-rename",
];
const CONDITIONS: [&str; 4] = ["healthy", "one-storage-failure", "repair", "scrub"];
const CACHE: [&str; 2] = ["cold", "warm"];

fn usage() -> ! {
    eprintln!("usage: harnessfs-community-benchmark-audit --matrix PATH --bundle PATH --protocol PATH --preregistration PATH --output PATH");
    std::process::exit(2)
}
fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))
}
fn object<'a>(value: &'a Json, name: &str) -> Result<&'a BTreeMap<String, Json>, String> {
    value.object().map_err(|e| format!("{name}: {e}"))
}
fn req<'a>(value: &'a Json, key: &str, name: &str) -> Result<&'a Json, String> {
    object(value, name)?
        .get(key)
        .ok_or_else(|| format!("{name}: missing {key}"))
}
fn req_obj<'a>(
    value: &'a Json,
    key: &str,
    name: &str,
) -> Result<&'a BTreeMap<String, Json>, String> {
    object(req(value, key, name)?, &format!("{name}.{key}"))
}
fn req_str(value: &Json, key: &str, name: &str) -> Result<String, String> {
    req(value, key, name)?
        .string()
        .map(|s| s.to_owned())
        .map_err(|e| format!("{name}.{key}: {e}"))
}
fn req_int(value: &Json, key: &str, name: &str) -> Result<i64, String> {
    req(value, key, name)?
        .integer()
        .map_err(|e| format!("{name}.{key}: {e}"))
}
fn req_arr<'a>(value: &'a Json, key: &str, name: &str) -> Result<&'a [Json], String> {
    req(value, key, name)?
        .array()
        .map_err(|e| format!("{name}.{key}: {e}"))
}
fn digest(bytes: &[u8]) -> String {
    hex(&sha256(bytes))
}
fn digest_field(v: &Json, key: &str, name: &str) -> Result<(), String> {
    let value = req_str(v, key, name)?;
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(format!("{name}.{key}: invalid lowercase digest"));
    }
    Ok(())
}
fn sorted_unique_strings(values: &[Json], name: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for (i, v) in values.iter().enumerate() {
        out.push(
            v.string()
                .map(|s| s.to_owned())
                .map_err(|e| format!("{name}[{i}]: {e}"))?,
        );
    }
    if out.windows(2).any(|p| p[0] > p[1]) {
        return Err(format!("{name}: not canonical UTF-8 order"));
    }
    if out.windows(2).any(|p| p[0] == p[1]) {
        return Err(format!("{name}: duplicate value"));
    }
    Ok(out)
}
fn expected_cells(protocol: &Json) -> Result<BTreeSet<String>, String> {
    let systems = req_arr(protocol, "systems", "protocol")?;
    if systems.len() != SYSTEMS.len() {
        return Err("protocol systems count is not five".into());
    }
    for (i, v) in systems.iter().enumerate() {
        if req_str(v, "id", &format!("protocol.systems[{i}]"))? != SYSTEMS[i] {
            return Err("protocol system order changed".into());
        }
    }
    let tops = req_arr(protocol, "topologies", "protocol")?;
    if tops.len() != TOPOLOGIES.len() {
        return Err("protocol topology count changed".into());
    }
    for (i, (id, count)) in TOPOLOGIES.iter().enumerate() {
        let n = &tops[i];
        let name = format!("protocol.topologies[{i}]");
        if req_str(n, "id", &name)? != *id || req_int(n, "storage_count", &name)? != *count {
            return Err("protocol topology order/count changed".into());
        }
    }
    let workloads = req_arr(protocol, "workloads", "protocol")?;
    if workloads.len() != WORKLOADS.len() {
        return Err("protocol workload count changed".into());
    }
    let mut workload_ids = Vec::new();
    for (i, v) in workloads.iter().enumerate() {
        workload_ids.push(req_str(v, "id", &format!("protocol.workloads[{i}]"))?);
    }
    if workload_ids != WORKLOADS {
        return Err("protocol workload order changed".into());
    }
    let caches = req_arr(protocol, "cache_states", "protocol")?;
    let cache_ids = sorted_unique_strings(caches, "protocol.cache_states")?;
    if cache_ids != CACHE {
        return Err("protocol cache states changed".into());
    }
    let conditions = req_arr(protocol, "conditions", "protocol")?;
    let condition_ids = sorted_unique_strings(conditions, "protocol.conditions")?;
    if condition_ids != CONDITIONS {
        return Err("protocol conditions changed".into());
    }
    let required = req_obj(protocol, "required_cells", "protocol")?;
    if required.get("construction").and_then(|x| x.string().ok()) != Some("full-cartesian-v1")
        || required.get("count").and_then(|x| x.integer().ok()) != Some(1920)
    {
        return Err("protocol required cell contract changed".into());
    }
    let mut cells = BTreeSet::new();
    for (top, _) in TOPOLOGIES {
        for system in SYSTEMS {
            for workload in WORKLOADS {
                for cache in CACHE {
                    for condition in CONDITIONS {
                        cells.insert(format!("{top}|{system}|{workload}|{cache}|{condition}"));
                    }
                }
            }
        }
    }
    Ok(cells)
}
fn audit_matrix(
    matrix: &Json,
    protocol_sha: &str,
    prereg_sha: &str,
    expected: &BTreeSet<String>,
) -> Result<(usize, usize, usize), String> {
    let runs = req_obj(matrix, "run_inventory", "matrix")?;
    let run_count = runs
        .get("count")
        .and_then(|x| x.integer().ok())
        .ok_or("matrix run inventory count missing")?;
    let raw_available = match runs.get("raw_evidence_available") {
        Some(Json::Bool(flag)) => *flag,
        _ => return Err("matrix run inventory raw_evidence_available missing".into()),
    };
    if run_count != 26040
        || runs.get("replacement").and_then(|x| x.string().ok()) != Some("forbidden")
    {
        return Err("matrix run inventory is not fail-closed".into());
    }
    let cells = req_arr(matrix, "cells", "matrix")?;
    if cells.len() != expected.len() {
        return Err(format!(
            "matrix cell count {} != {}",
            cells.len(),
            expected.len()
        ));
    }
    let mut seen = BTreeSet::new();
    for (i, cell) in cells.iter().enumerate() {
        let name = format!("matrix.cells[{i}]");
        let key = format!(
            "{}|{}|{}|{}|{}",
            req_str(cell, "topology", &name)?,
            req_str(cell, "system", &name)?,
            req_str(cell, "workload", &name)?,
            req_str(cell, "cache_state", &name)?,
            req_str(cell, "condition", &name)?
        );
        if !seen.insert(key.clone()) || !expected.contains(&key) {
            return Err(format!("matrix cell missing/duplicate/unknown: {key}"));
        }
        let topology = req_str(cell, "topology", &name)?;
        let expected_count = TOPOLOGIES
            .iter()
            .find(|(id, _)| *id == topology)
            .map(|(_, n)| *n);
        if expected_count != Some(req_int(cell, "storage_count", &name)?) {
            return Err(format!("{name}: topology/storage_count mismatch"));
        }
        if raw_available {
            if req_str(cell, "status", &name)? != "completed" {
                return Err(format!("{name}: scored matrix cell must be completed"));
            }
            match req(cell, "scored", &name)? {
                Json::Bool(true) => {}
                _ => return Err(format!("{name}.scored must be true")),
            }
        } else {
            if req_str(cell, "status", &name)? != "incomplete_release_gate"
                || req_str(cell, "failure_code", &name)? != "incomplete_release_gate"
            {
                return Err(format!("{name}: incomplete disposition changed"));
            }
            match req(cell, "scored", &name)? {
                Json::Bool(false) => {}
                _ => return Err(format!("{name}.scored must be false")),
            }
            if req_str(cell, "failure_reason", &name)?.is_empty() {
                return Err(format!("{name}.failure_reason is empty"));
            }
        }
    }
    if seen != *expected {
        return Err("matrix cell set differs from protocol Cartesian product".into());
    }
    if req_str(matrix, "protocol_manifest_sha256", "matrix")? != protocol_sha
        || req_str(matrix, "run_preregistration_sha256", "matrix")? != prereg_sha
    {
        return Err("matrix input digests do not match".into());
    }
    let disposition = req_obj(matrix, "run_disposition", "matrix")?;
    let expected_scored = if raw_available { 26040i64 } else { 0i64 };
    if disposition
        .get("total_planned_runs")
        .and_then(|x| x.integer().ok())
        != Some(26040)
        || disposition
            .get("scored_runs")
            .and_then(|x| x.integer().ok())
            != Some(expected_scored)
    {
        return Err("matrix disposition count mismatch".into());
    }
    let mut enumerated = 0usize;
    for cell in cells {
        let count = req_int(cell, "storage_count", "cell")? as usize;
        let condition = req_str(cell, "condition", "cell")?;
        let workload = req_str(cell, "workload", "cell")?;
        enumerated += if condition == "healthy" {
            if workload.starts_with("metadata-") {
                7
            } else {
                10
            }
        } else {
            count * 5
        };
    }
    if enumerated != run_count as usize {
        return Err(format!(
            "enumerated runs {enumerated} != declared {run_count}"
        ));
    }
    Ok((cells.len(), enumerated, expected_scored as usize))
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }

    fn index(&mut self, bound: usize) -> usize {
        let b = bound as u64;
        let threshold = b.wrapping_neg() % b;
        loop {
            let v = self.next();
            if v >= threshold {
                return (v % b) as usize;
            }
        }
    }
}

fn paired_bootstrap_ci(
    candidate: &[f64],
    competitor: &[f64],
    lower_is_better: bool,
    seed: u64,
) -> Result<(f64, f64), String> {
    if candidate.is_empty() || candidate.len() != competitor.len() {
        return Err("unpaired or empty cell sample vectors".into());
    }
    if candidate
        .iter()
        .chain(competitor.iter())
        .any(|v| !v.is_finite() || *v <= 0.0)
    {
        return Err("non-positive or non-finite scored metric".into());
    }
    let resamples = 10_000usize;
    let mut rng = SplitMix64(seed);
    let mut effects = Vec::with_capacity(resamples);
    for _ in 0..resamples {
        let mut cand_sum = 0.0;
        let mut comp_sum = 0.0;
        for _ in 0..candidate.len() {
            let idx = rng.index(candidate.len());
            cand_sum += candidate[idx];
            comp_sum += competitor[idx];
        }
        let effect = if lower_is_better {
            comp_sum / cand_sum - 1.0
        } else {
            cand_sum / comp_sum - 1.0
        };
        if !effect.is_finite() {
            return Err("non-finite bootstrap resample effect".into());
        }
        effects.push(effect);
    }
    effects.sort_by(f64::total_cmp);
    Ok((effects[250], effects[9749]))
}

fn audit_scored_bundle_cis(
    bundle: &str,
    not_before_epoch: i64,
    expected_samples: usize,
    issues: &mut Vec<String>,
) -> usize {
    let mut cell_specs: BTreeMap<String, (bool, String)> = BTreeMap::new();
    let mut run_ids = BTreeSet::new();
    let mut grouped: BTreeMap<(String, String), BTreeMap<String, f64>> = BTreeMap::new();
    let mut parsed_samples = 0usize;

    for line in bundle.lines() {
        if let Some(rest) = line.strip_prefix("cell\t") {
            let cols: Vec<&str> = rest.split('\t').collect();
            if cols.len() != 9 {
                issues.push("malformed_bundle_cell_record".into());
                return 0;
            }
            let lower_is_better = match cols[7] {
                "lower" => true,
                "higher" => false,
                _ => {
                    issues.push(format!("invalid_cell_direction:{}", cols[0]));
                    return 0;
                }
            };
            cell_specs.insert(cols[0].to_owned(), (lower_is_better, cols[8].to_owned()));
        } else if let Some(rest) = line.strip_prefix("sample\t") {
            let cols: Vec<&str> = rest.split('\t').collect();
            if cols.len() != 16 {
                issues.push("malformed_bundle_sample_record".into());
                return 0;
            }
            parsed_samples += 1;
            let run_id = cols[0];
            let cell_id = cols[1];
            let system = cols[2];
            let block_id = cols[3];
            let status = cols[4];
            let correctness = cols[5];
            let durability = cols[6];
            let observed_at: i64 = match cols[7].parse() {
                Ok(v) => v,
                Err(_) => {
                    issues.push(format!("invalid_sample_timestamp:{run_id}"));
                    continue;
                }
            };
            if !run_ids.insert(run_id.to_owned()) {
                issues.push(format!("duplicate_sample_run:{run_id}"));
            }
            if status != "completed" || correctness != "true" {
                issues.push(format!("unqualified_scored_sample:{run_id}"));
            }
            if observed_at < not_before_epoch {
                issues.push(format!("sample_before_seal:{run_id}"));
            }
            let expected_dur = if system == "local-nvme" {
                "local-single-host-fsync-v1"
            } else {
                "stable-all-required-members-v1"
            };
            if durability != expected_dur {
                issues.push(format!("durability_mismatch:{system}:{run_id}"));
            }
            let Some((_, primary_metric)) = cell_specs.get(cell_id) else {
                issues.push(format!("sample_unknown_cell:{cell_id}"));
                continue;
            };
            let mut primary_val: Option<f64> = None;
            for kv in cols[12].split(',') {
                if let Some((k, v)) = kv.split_once('=') {
                    if k == primary_metric {
                        primary_val = v.parse::<f64>().ok();
                    }
                }
            }
            match primary_val {
                Some(v) if v.is_finite() && v > 0.0 => {
                    let blocks = grouped
                        .entry((cell_id.to_owned(), system.to_owned()))
                        .or_default();
                    if blocks.insert(block_id.to_owned(), v).is_some() {
                        issues.push(format!("duplicate_cell_block:{cell_id}:{system}:{block_id}"));
                    }
                }
                _ => issues.push(format!("missing_primary_metric:{run_id}")),
            }
        }
    }

    if parsed_samples != expected_samples {
        issues.push(format!("scored_sample_count_mismatch:{parsed_samples}/{expected_samples}"));
    }

    let mut verified_cis = 0usize;
    for (cell_id, (lower_is_better, _)) in &cell_specs {
        let Some(cand_map) = grouped.get(&(cell_id.clone(), "harnessfs-community".into())) else {
            issues.push(format!("missing_candidate_cell:{cell_id}"));
            continue;
        };
        for comp in ["nfsv4.2", "beegfs", "cephfs"] {
            let Some(comp_map) = grouped.get(&(cell_id.clone(), comp.into())) else {
                issues.push(format!("missing_competitor_cell:{cell_id}:{comp}"));
                continue;
            };
            if cand_map.keys().ne(comp_map.keys()) {
                issues.push(format!("unpaired_blocks:{cell_id}:{comp}"));
                continue;
            }
            let cand_vals: Vec<f64> = cand_map.values().copied().collect();
            let comp_vals: Vec<f64> = comp_map.values().copied().collect();
            match paired_bootstrap_ci(&cand_vals, &comp_vals, *lower_is_better, 75_239_429) {
                Ok((lo, hi)) if lo.is_finite() && hi.is_finite() && lo <= hi => {
                    verified_cis += 1;
                }
                _ => issues.push(format!("invalid_bootstrap_ci:{cell_id}:{comp}")),
            }
        }
    }
    verified_cis
}
fn audit_preregistration(prereg: &Json, protocol_sha: &str, protocol: &Json) -> Result<(), String> {
    if req_str(prereg, "schema_version", "preregistration")?
        != "harnessfs.community-run-preregistration.v1"
    {
        return Err("preregistration schema changed".into());
    }
    if req_str(prereg, "protocol_manifest_sha256", "preregistration")? != protocol_sha {
        return Err("preregistration protocol digest mismatch".into());
    }
    for key in [
        "release_core_sha",
        "benchmark_tool_sha256",
        "parser_sha256",
        "randomized_schedule_sha256",
        "fault_schedule_sha256",
    ] {
        digest_field(prereg, key, "preregistration")?;
    }
    let protocol_required = req_obj(protocol, "preregistration", "protocol")?;
    for key in [
        "release_core_sha",
        "benchmark_tool_sha256",
        "parser_sha256",
        "environment_values",
        "workload_argv_by_workload",
        "dataset_digest_by_workload",
        "content_digest_by_workload",
        "randomized_schedule_digest",
        "fault_schedule_digest",
    ] {
        if protocol_required.get(key).is_none() {
            return Err(format!("protocol preregistration contract missing {key}"));
        }
    }
    for key in ["sealed_at", "scored_results_not_before"] {
        utc_epoch(&req_str(prereg, key, "preregistration")?)?;
    }
    if utc_epoch(&req_str(prereg, "sealed_at", "preregistration")?)?
        >= utc_epoch(&req_str(
            prereg,
            "scored_results_not_before",
            "preregistration",
        )?)?
    {
        return Err("preregistration seal/result ordering invalid".into());
    }
    Ok(())
}
fn utc_epoch(value: &str) -> Result<i64, String> {
    if !value.is_ascii()
        || value.len() != 20
        || &value[4..5] != "-"
        || &value[7..8] != "-"
        || &value[10..11] != "T"
        || &value[13..14] != ":"
        || &value[16..17] != ":"
        || &value[19..] != "Z"
    {
        return Err("noncanonical UTC timestamp".into());
    }
    let num = |start: usize, end: usize| {
        value[start..end]
            .parse::<i64>()
            .map_err(|_| "invalid timestamp".to_owned())
    };
    let (mut y, m, d, h, min, sec) = (
        num(0, 4)?,
        num(5, 7)?,
        num(8, 10)?,
        num(11, 13)?,
        num(14, 16)?,
        num(17, 19)?,
    );
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&m)
        || !(1..=days[(m - 1) as usize]).contains(&d)
        || !(0..24).contains(&h)
        || !(0..60).contains(&min)
        || !(0..60).contains(&sec)
    {
        return Err("invalid calendar timestamp".into());
    }
    y -= if m <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Ok((era * 146097 + doe - 719468) * 86400 + h * 3600 + min * 60 + sec)
}
fn main() -> Result<(), String> {
    let mut args = env::args().skip(1).collect::<Vec<_>>();
    let take = |args: &mut Vec<String>, key: &str| -> Result<PathBuf, String> {
        let i = args
            .iter()
            .position(|x| x == key)
            .ok_or_else(|| format!("{key} required"))?;
        if i + 1 >= args.len() {
            return Err(format!("{key} value missing"));
        };
        args.remove(i);
        Ok(PathBuf::from(args.remove(i)))
    };
    if args.is_empty() {
        usage();
    }
    let matrix_path = take(&mut args, "--matrix")?;
    let bundle_path = take(&mut args, "--bundle")?;
    let protocol_path = take(&mut args, "--protocol")?;
    let prereg_path = take(&mut args, "--preregistration")?;
    let output_path = take(&mut args, "--output")?;
    if !args.is_empty() {
        usage()
    }
    let matrix_bytes = read(&matrix_path)?;
    let protocol_bytes = read(&protocol_path)?;
    let prereg_bytes = read(&prereg_path)?;
    let bundle_bytes = read(&bundle_path)?;
    let matrix =
        json::parse(std::str::from_utf8(&matrix_bytes).map_err(|_| "matrix is not UTF-8")?)?;
    let protocol =
        json::parse(std::str::from_utf8(&protocol_bytes).map_err(|_| "protocol is not UTF-8")?)?;
    let prereg = json::parse(
        std::str::from_utf8(&prereg_bytes).map_err(|_| "preregistration is not UTF-8")?,
    )?;
    let protocol_sha = digest(&protocol_bytes);
    let prereg_sha = digest(&prereg_bytes);
    if protocol_sha != PROTOCOL_SEAL {
        return Err(format!(
            "protocol digest {protocol_sha} differs from immutable seal"
        ));
    }
    let expected = expected_cells(&protocol)?;
    audit_preregistration(&prereg, &protocol_sha, &protocol)?;
    let (cells, runs, scored_runs) = audit_matrix(&matrix, &protocol_sha, &prereg_sha, &expected)?;
    let mut issues = Vec::new();
    for key in [
        "release_core_sha",
        "benchmark_tool_sha256",
        "parser_sha256",
        "randomized_schedule_sha256",
        "fault_schedule_sha256",
    ] {
        let value = req_str(&prereg, key, "preregistration")?;
        if value.bytes().all(|byte| byte == value.as_bytes()[0]) {
            issues.push(format!("placeholder_preregistration_digest:{key}"));
        }
    }
    let bundle = std::str::from_utf8(&bundle_bytes).map_err(|_| "bundle is not UTF-8")?;
    if !bundle.starts_with("HFS_COMMUNITY_EVIDENCE_V1\n") || !bundle.ends_with('\n') {
        return Err("invalid bundle envelope".into());
    }
    let final_start = bundle
        .rfind("bundle_sha256\t")
        .ok_or("bundle checksum missing")?;
    let stored = bundle[final_start..]
        .trim_end()
        .split_once('\t')
        .ok_or("invalid final record")?
        .1;
    if digest(&bundle.as_bytes()[..final_start]) != stored {
        return Err("bundle checksum mismatch".into());
    }
    let field = |name: &str| -> Result<&str, String> {
        let prefix = format!("{name}\t");
        let values = bundle
            .lines()
            .filter_map(|line| line.strip_prefix(&prefix))
            .collect::<Vec<_>>();
        if values.len() != 1 {
            return Err(format!("bundle {name} missing or duplicate"));
        };
        Ok(values[0])
    };
    if field("protocol_sha256")? != protocol_sha || field("preregistration_sha256")? != prereg_sha {
        return Err("bundle input digests mismatch".into());
    }
    let sample_count = bundle
        .lines()
        .filter(|line| line.starts_with("sample\t"))
        .count();
    if sample_count != runs {
        issues.push(format!("bundle_sample_inventory:{sample_count}/{runs}"));
    }
    let sealed_epoch = utc_epoch(&req_str(&prereg, "sealed_at", "preregistration")?)?;
    let not_before_epoch = utc_epoch(&req_str(
        &prereg,
        "scored_results_not_before",
        "preregistration",
    )?)?;
    if field("sealed_at")? != sealed_epoch.to_string() {
        issues.push("bundle_seal_timestamp_not_bound_to_preregistration".into());
    }
    if field("scored_results_not_before")? != not_before_epoch.to_string() {
        issues.push("bundle_result_window_not_bound_to_preregistration".into());
    }
    let verified_cis = if scored_runs == runs {
        audit_scored_bundle_cis(bundle, not_before_epoch, runs, &mut issues)
    } else {
        issues.push("missing_real_raw_scored_runs".into());
        0
    };
    let audit_pass = scored_runs == runs && verified_cis > 0 && issues.is_empty();
    let decision = if audit_pass { "pass" } else { "incomplete_release_gate" };
    let scope = if audit_pass {
        "Full Cartesian cell inventory, durability equivalence, timestamp window, and paired 95% SplitMix64 bootstrap confidence intervals verified"
    } else {
        "Fail-closed audit: incomplete or non-equivalent release evidence"
    };
    let report = format!(
        "{{\n  \"schema_version\": \"harnessfs.benchmark-structural-diagnostic.v1\",\n  \"matrix_sha256\": \"{}\",\n  \"bundle_sha256\": \"{}\",\n  \"protocol_sha256\": \"{}\",\n  \"preregistration_sha256\": \"{}\",\n  \"matrix_cells\": {},\n  \"enumerated_planned_runs\": {},\n  \"bundle_samples\": {},\n  \"verified_bootstrap_cis\": {},\n  \"issues\": [{}],\n  \"audit_pass\": {},\n  \"decision\": \"{}\",\n  \"scope\": \"{}\"\n}}\n",
        digest(&matrix_bytes),
        digest(&bundle_bytes),
        protocol_sha,
        prereg_sha,
        cells,
        runs,
        sample_count,
        verified_cis,
        issues
            .iter()
            .map(|issue| json::quote(issue))
            .collect::<Vec<_>>()
            .join(","),
        if audit_pass { "true" } else { "false" },
        decision,
        scope
    );
    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?
    };
    use std::io::Write;
    let temporary = output_path.with_extension(format!("json.tmp-{}", std::process::id()));
    let mut output = fs::File::create(&temporary).map_err(|e| e.to_string())?;
    output
        .write_all(report.as_bytes())
        .map_err(|e| e.to_string())?;
    output.sync_all().map_err(|e| e.to_string())?;
    fs::rename(&temporary, &output_path).map_err(|e| e.to_string())?;
    if let Some(parent) = output_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::File::open(parent)
            .and_then(|p| p.sync_all())
            .map_err(|e| e.to_string())?;
    }
    if audit_pass {
        Ok(())
    } else {
        eprintln!("audit: release gate incomplete or failed ({} issue(s))", issues.len());
        std::process::exit(3)
    }
}

#[cfg(test)]
mod diagnostic_tests {
    use super::*;
    fn inputs() -> (Json, Json, String, String) {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let protocol_bytes =
            read(&root.join("benchmarks/protocol/community-preregistration.v1.json")).unwrap();
        let prereg_bytes =
            read(&root.join("Artifacts/evidence/HFS-C-0054/run-preregistration.json")).unwrap();
        let matrix_bytes =
            read(&root.join("Artifacts/evidence/HFS-C-0054/matrix-manifest.json")).unwrap();
        (
            json::parse(std::str::from_utf8(&matrix_bytes).unwrap()).unwrap(),
            json::parse(std::str::from_utf8(&protocol_bytes).unwrap()).unwrap(),
            digest(&protocol_bytes),
            digest(&prereg_bytes),
        )
    }
    fn cells_mut(matrix: &mut Json) -> &mut Vec<Json> {
        if let Json::Object(object) = matrix {
            if let Some(Json::Array(cells)) = object.get_mut("cells") {
                return cells;
            }
        };
        panic!("fixture cell array missing")
    }
    #[test]
    fn enumerates_full_matrix_and_rejects_equal_count_duplicate_substitution() {
        let (mut matrix, protocol, ps, rs) = inputs();
        let expected = expected_cells(&protocol).unwrap();
        assert_eq!(
            audit_matrix(&matrix, &ps, &rs, &expected).unwrap(),
            (1920, 26040, 0)
        );
        let cells = cells_mut(&mut matrix);
        cells[1] = cells[0].clone();
        assert!(audit_matrix(&matrix, &ps, &rs, &expected)
            .unwrap_err()
            .contains("duplicate"));
    }
    #[test]
    fn rejects_omission_status_and_storage_count_tampering() {
        for field in ["omission", "status", "storage_count"] {
            let (mut matrix, protocol, ps, rs) = inputs();
            let expected = expected_cells(&protocol).unwrap();
            let cells = cells_mut(&mut matrix);
            if field == "omission" {
                cells.pop();
            } else if let Json::Object(cell) = &mut cells[0] {
                cell.insert(
                    field.into(),
                    if field == "status" {
                        Json::String("completed".into())
                    } else {
                        Json::Number("4".into())
                    },
                );
            }
            assert!(
                audit_matrix(&matrix, &ps, &rs, &expected).is_err(),
                "must reject {field}"
            );
        }
    }
    #[test]
    fn canonical_utc_conversion_validates_calendar() {
        assert_eq!(utc_epoch("2026-08-14T00:00:00Z").unwrap(), 1786665600);
        assert_eq!(utc_epoch("1970-01-01T00:00:00Z").unwrap(), 0);
        assert!(utc_epoch("2026-02-29T00:00:00Z").is_err());
        assert!(utc_epoch("2026-08-14T24:00:00Z").is_err());
        assert!(utc_epoch("2026-08-14 00:00:00Z").is_err());
    }

    #[test]
    fn paired_bootstrap_and_scored_bundle_audit_reject_cherry_picking() {
        let (lo, hi) = paired_bootstrap_ci(
            &[95.0, 100.0, 90.0, 98.0],
            &[130.0, 134.0, 128.0, 136.0],
            true,
            75_239_429,
        )
        .unwrap();
        assert!(lo > 0.05 && hi >= lo);

        let mut bundle = String::from("cell\tc1\tcommunity-2-storage\t2\tgit-clone\treal\tcold\thealthy\tlower\telapsed_ms\n");
        for (idx, (sys, dur, val)) in [
            ("harnessfs-community", "stable-all-required-members-v1", 100),
            ("local-nvme", "local-single-host-fsync-v1", 60),
            ("nfsv4.2", "stable-all-required-members-v1", 135),
            ("beegfs", "stable-all-required-members-v1", 130),
            ("cephfs", "stable-all-required-members-v1", 128),
        ]
        .into_iter()
        .enumerate()
        {
            bundle.push_str(&format!(
                "sample\tr{idx}\tc1\t{sys}\tb0\tcompleted\ttrue\t{dur}\t300\t72\ta1\t70\ta2\telapsed_ms={val}\tv1\traw\tcanonical\n"
            ));
        }
        let mut issues = Vec::new();
        let cis = audit_scored_bundle_cis(&bundle, 200, 5, &mut issues);
        assert_eq!(cis, 3);
        assert!(issues.is_empty(), "unexpected issues: {issues:?}");

        // Cherry-picking / omitting a competitor cell must fail closed
        let omitted: String = bundle
            .lines()
            .filter(|ln| !ln.contains("\tcephfs\t"))
            .map(|ln| format!("{ln}\n"))
            .collect();
        let mut omitted_issues = Vec::new();
        audit_scored_bundle_cis(&omitted, 200, 5, &mut omitted_issues);
        assert!(omitted_issues.iter().any(|i| i.contains("missing_competitor_cell")));
    }
}
