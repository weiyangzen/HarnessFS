//! Fail-closed analysis for the sealed HarnessFS Community benchmark.
//!
//! The bundle format is intentionally small and dependency-free.  It is a
//! canonical evidence ledger rather than a best-effort report: checksums bind
//! the protocol, parser input, raw outcome, manifest, and complete bundle.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const SCHEMA_VERSION: &str = "harnessfs-community-evidence-v1";
pub const SEALED_PROTOCOL_SHA256: &str =
    "16e1486b0910d560c48fd3fbef78fc7c84eb0209184f5745dcce51ce3df6a4c7";
pub const STABLE_DURABILITY: &str = "stable-all-required-members-v1";
pub const BOOTSTRAP_RESAMPLES: usize = 10_000;
pub const PRACTICAL_MARGIN: f64 = 0.05;

pub const REQUIRED_METRICS: [&str; 12] = [
    "elapsed_ms", "throughput", "latency_p50_ns", "latency_p95_ns", "latency_p99_ns",
    "cpu_time_ms", "cpu_cycles_per_byte", "peak_rss_bytes",
    "network_bytes_per_logical_byte", "ec_amplification", "rebuild_time_ms",
    "foreground_latency_p99_under_repair_ns",
];

#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Digest([u8; 32]);

impl Digest {
    pub fn from_hex(value: &str) -> Result<Self, AnalysisError> {
        if value.len() != 64 { return Err(AnalysisError::Invalid("digest must contain 64 hex characters".into())); }
        let mut bytes = [0u8; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
                .map_err(|_| AnalysisError::Invalid("digest is not lower-case hexadecimal".into()))?;
        }
        if value != hex(&bytes) { return Err(AnalysisError::Invalid("digest must be lower-case hexadecimal".into())); }
        Ok(Self(bytes))
    }

    pub fn to_hex(self) -> String { hex(&self.0) }
}

impl fmt::Debug for Digest { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.to_hex()) } }
impl fmt::Display for Digest { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.to_hex()) } }

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AnalysisError { Invalid(String), Io(String), Integrity(String) }
impl fmt::Display for AnalysisError { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{self:?}") } }
impl std::error::Error for AnalysisError {}

fn invalid(message: impl Into<String>) -> AnalysisError { AnalysisError::Invalid(message.into()) }
fn integrity(message: impl Into<String>) -> AnalysisError { AnalysisError::Integrity(message.into()) }
fn hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }
fn unhex(value: &str) -> Result<Vec<u8>, AnalysisError> {
    if value.len() % 2 != 0 || !value.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        return Err(invalid("opaque byte field is not lower-case hexadecimal"));
    }
    (0..value.len()).step_by(2).map(|i| u8::from_str_radix(&value[i..i + 2], 16)
        .map_err(|_| invalid("opaque byte field is invalid hexadecimal"))).collect()
}

// SHA-256 is kept local so report reproduction has no dependency or platform
// toolchain variation.
pub fn sha256(input: &[u8]) -> Digest {
    const H0: [u32; 8] = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    const K: [u32; 64] = [
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,
        0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,
        0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,
        0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
        0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
    ];
    let mut bytes = input.to_vec();
    let bits = (bytes.len() as u64).wrapping_mul(8);
    bytes.push(0x80); while bytes.len() % 64 != 56 { bytes.push(0); }
    bytes.extend_from_slice(&bits.to_be_bytes());
    let mut state = H0;
    for chunk in bytes.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes(chunk[i*4..i*4+4].try_into().expect("word")); }
        for i in 16..64 {
            let a = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let b = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(a).wrapping_add(w[i-7]).wrapping_add(b);
        }
        let [mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut h] = state;
        for i in 0..64 {
            let s1=e.rotate_right(6)^e.rotate_right(11)^e.rotate_right(25); let ch=(e&f)^(!e&g);
            let t1=h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0=a.rotate_right(2)^a.rotate_right(13)^a.rotate_right(22); let maj=(a&b)^(a&c)^(b&c);
            let t2=s0.wrapping_add(maj); h=g; g=f; f=e; e=d.wrapping_add(t1); d=c; c=b; b=a; a=t1.wrapping_add(t2);
        }
        for (slot, value) in state.iter_mut().zip([a,b,c,d,e,f,g,h]) { *slot = slot.wrapping_add(value); }
    }
    let mut result = [0u8; 32];
    for (i, value) in state.iter().enumerate() { result[i*4..i*4+4].copy_from_slice(&value.to_be_bytes()); }
    Digest(result)
}

fn field_digest(tag: &str, fields: &[&str]) -> Digest {
    let mut bytes = tag.as_bytes().to_vec(); bytes.push(0);
    for field in fields { bytes.extend_from_slice(&(field.len() as u64).to_be_bytes()); bytes.extend_from_slice(field.as_bytes()); }
    sha256(&bytes)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SystemRole { Candidate, DistributedCompetitor, HardwareCeiling }
impl SystemRole {
    fn parse(s: &str) -> Result<Self, AnalysisError> { match s { "candidate" => Ok(Self::Candidate), "distributed-competitor" => Ok(Self::DistributedCompetitor), "hardware-ceiling" => Ok(Self::HardwareCeiling), _ => Err(invalid("unknown system role")) } }
    fn as_str(self) -> &'static str { match self { Self::Candidate => "candidate", Self::DistributedCompetitor => "distributed-competitor", Self::HardwareCeiling => "hardware-ceiling" } }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction { Lower, Higher }
impl Direction {
    fn parse(s: &str) -> Result<Self, AnalysisError> { match s { "lower" => Ok(Self::Lower), "higher" => Ok(Self::Higher), _ => Err(invalid("unknown metric direction")) } }
    fn as_str(self) -> &'static str { match self { Self::Lower => "lower", Self::Higher => "higher" } }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkloadClass { Real, Macro, Micro }
impl WorkloadClass {
    fn parse(s: &str) -> Result<Self, AnalysisError> { match s { "real" => Ok(Self::Real), "macro" => Ok(Self::Macro), "micro" => Ok(Self::Micro), _ => Err(invalid("unknown workload class")) } }
    fn as_str(self) -> &'static str { match self { Self::Real => "real", Self::Macro => "macro", Self::Micro => "micro" } }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SystemSpec { pub id: String, pub role: SystemRole }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CellSpec {
    pub id: Digest,
    pub topology: String,
    pub storage_count: u32,
    pub workload: String,
    pub workload_class: WorkloadClass,
    pub cache_state: String,
    pub condition: String,
    pub direction: Direction,
    pub primary_metric: String,
}
impl CellSpec {
    pub fn derived_id(&self) -> Digest { field_digest("hfs-community-cell-v1", &[&self.topology, &self.storage_count.to_string(), &self.workload, self.workload_class.as_str(), &self.cache_state, &self.condition, self.direction.as_str(), &self.primary_metric]) }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockSpec { pub cell_id: Digest, pub id: String, pub repetition: u32, pub fault_identity: String }
impl BlockSpec { pub fn derived_id(&self) -> Digest { field_digest("hfs-community-block-v1", &[&self.cell_id.to_hex(), &self.repetition.to_string(), &self.fault_identity]) } }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Aggregate { Mean, Max, P50, P95, P99 }
impl Aggregate {
    fn parse(s: &str) -> Result<Self, AnalysisError> { match s { "mean" => Ok(Self::Mean), "max" => Ok(Self::Max), "p50" => Ok(Self::P50), "p95" => Ok(Self::P95), "p99" => Ok(Self::P99), _ => Err(invalid("unknown threshold aggregate")) } }
    fn as_str(self) -> &'static str { match self { Self::Mean => "mean", Self::Max => "max", Self::P50 => "p50", Self::P95 => "p95", Self::P99 => "p99" } }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operator { Lte, Gte }
impl Operator {
    fn parse(s: &str) -> Result<Self, AnalysisError> { match s { "lte" => Ok(Self::Lte), "gte" => Ok(Self::Gte), _ => Err(invalid("unknown threshold operator")) } }
    fn as_str(self) -> &'static str { match self { Self::Lte => "lte", Self::Gte => "gte" } }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Threshold { pub id: String, pub cell_id: Digest, pub metric: String, pub aggregate: Aggregate, pub operator: Operator, pub value: u64 }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Manifest {
    pub protocol_sha256: Digest,
    pub preregistration_sha256: Digest,
    pub sealed_at: u64,
    pub scored_results_not_before: u64,
    pub observed_at: u64,
    pub repetitions: u32,
    pub bootstrap_seed: u64,
    pub practical_margin_ppm: u64,
    pub systems: Vec<SystemSpec>,
    pub cells: Vec<CellSpec>,
    pub blocks: Vec<BlockSpec>,
    pub thresholds: Vec<Threshold>,
    pub claims: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SampleStatus { Completed, Failed, TimedOut, Excluded }
impl SampleStatus {
    fn parse(s: &str) -> Result<Self, AnalysisError> { match s { "completed" => Ok(Self::Completed), "failed" => Ok(Self::Failed), "timed_out" => Ok(Self::TimedOut), "excluded" => Ok(Self::Excluded), _ => Err(invalid("unknown sample status")) } }
    fn as_str(self) -> &'static str { match self { Self::Completed => "completed", Self::Failed => "failed", Self::TimedOut => "timed_out", Self::Excluded => "excluded" } }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Sample {
    pub run_id: Digest,
    pub cell_id: Digest,
    pub system: String,
    pub block_id: String,
    pub status: SampleStatus,
    pub correctness: bool,
    pub durability_profile: String,
    pub observed_at: u64,
    pub raw_outcome: Vec<u8>,
    pub parser_input: Vec<u8>,
    pub metrics: BTreeMap<String, u64>,
}
impl Sample {
    pub fn derived_run_id(&self) -> Digest { field_digest("hfs-community-run-v1", &[&self.cell_id.to_hex(), &self.system, &self.block_id]) }
    pub fn raw_sha256(&self) -> Digest { sha256(&self.raw_outcome) }
    pub fn parser_input_sha256(&self) -> Digest { sha256(&self.parser_input) }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Bundle { pub manifest: Manifest, pub samples: Vec<Sample> }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustAnchor { pub protocol_sha256: Digest, pub preregistration_sha256: Digest }
impl TrustAnchor {
    pub fn sealed_protocol(preregistration_sha256: Digest) -> Self { Self { protocol_sha256: Digest::from_hex(SEALED_PROTOCOL_SHA256).expect("sealed digest"), preregistration_sha256 } }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompletenessIssue { pub kind: String, pub key: String, pub detail: String }

#[derive(Clone, Debug)]
pub struct MetricSummary { pub metric: String, pub mean: f64, pub p50: u64, pub p95: u64, pub p99: u64, pub max: u64 }
#[derive(Clone, Debug)]
pub struct CellSummary { pub cell_id: Digest, pub system: String, pub metrics: Vec<MetricSummary> }
#[derive(Clone, Debug)]
pub struct PairedComparison { pub cell_id: Digest, pub competitor: String, pub ratio: f64, pub ci_lower: f64, pub ci_upper: f64, pub label: String }
#[derive(Clone, Debug)]
pub struct Composite { pub competitor: String, pub ratio: f64, pub ci_lower: f64, pub ci_upper: f64, pub pass: bool }
#[derive(Clone, Debug)]
pub struct ThresholdResult { pub id: String, pub observed: Option<f64>, pub pass: bool }

#[derive(Clone, Debug)]
pub struct Report {
    pub bundle_sha256: Digest,
    pub manifest_sha256: Digest,
    pub issues: Vec<CompletenessIssue>,
    pub claims: Vec<String>,
    pub summaries: Vec<CellSummary>,
    pub comparisons: Vec<PairedComparison>,
    pub composites: Vec<Composite>,
    pub thresholds: Vec<ThresholdResult>,
    pub pass: bool,
    pub markdown: String,
}

pub fn manifest_digest(manifest: &Manifest) -> Digest {
    let mut out = String::from("HFS_COMMUNITY_EVIDENCE_V1\n");
    write_manifest_records(manifest, &mut out, false);
    sha256(out.as_bytes())
}

pub fn bundle_digest(bundle: &Bundle) -> Digest { sha256(&bundle_bytes(bundle, false)) }

impl Bundle {
    pub fn to_bytes(&self) -> Vec<u8> { bundle_bytes(self, true) }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AnalysisError> {
        let text = std::str::from_utf8(bytes).map_err(|_| invalid("bundle is not UTF-8"))?;
        if !text.ends_with('\n') { return Err(invalid("bundle must end with one newline")); }
        let lines: Vec<&str> = text.lines().collect();
        if lines.first().copied() != Some("HFS_COMMUNITY_EVIDENCE_V1") { return Err(invalid("wrong evidence schema header")); }
        let final_line = lines.last().ok_or_else(|| invalid("empty bundle"))?;
        let final_parts: Vec<_> = final_line.split('\t').collect();
        if final_parts.len() != 2 || final_parts[0] != "bundle_sha256" { return Err(invalid("bundle checksum must be final record")); }
        let stored_bundle = Digest::from_hex(final_parts[1])?;
        let prefix_end = text.rfind("bundle_sha256\t").ok_or_else(|| invalid("bundle checksum missing"))?;
        if sha256(text[..prefix_end].as_bytes()) != stored_bundle { return Err(integrity("bundle checksum mismatch")); }
        let mut at = 1usize;
        let protocol = take_digest(&lines, &mut at, "protocol_sha256")?;
        let prereg = take_digest(&lines, &mut at, "preregistration_sha256")?;
        let sealed_at = take_u64(&lines, &mut at, "sealed_at")?;
        let not_before = take_u64(&lines, &mut at, "scored_results_not_before")?;
        let observed_at = take_u64(&lines, &mut at, "observed_at")?;
        let repetitions = take_u32(&lines, &mut at, "repetitions")?;
        let bootstrap = take_u64(&lines, &mut at, "bootstrap")?;
        let margin = take_u64(&lines, &mut at, "margin_ppm")?;
        let systems_count = take_count(&lines, &mut at, "systems")?;
        let mut systems = Vec::new();
        for _ in 0..systems_count { let p = fields(&lines, &mut at, "system", 3)?; systems.push(SystemSpec { id: text_field(p[1])?, role: SystemRole::parse(p[2])? }); }
        let cells_count = take_count(&lines, &mut at, "cells")?;
        let mut cells = Vec::new();
        for _ in 0..cells_count {
            let p = fields(&lines, &mut at, "cell", 10)?;
            cells.push(CellSpec { id: Digest::from_hex(p[1])?, topology: text_field(p[2])?, storage_count: p[3].parse().map_err(|_| invalid("invalid storage count"))?, workload: text_field(p[4])?, workload_class: WorkloadClass::parse(p[5])?, cache_state: text_field(p[6])?, condition: text_field(p[7])?, direction: Direction::parse(p[8])?, primary_metric: text_field(p[9])? });
        }
        let blocks_count = take_count(&lines, &mut at, "blocks")?;
        let mut blocks = Vec::new();
        for _ in 0..blocks_count { let p = fields(&lines, &mut at, "block", 5)?; blocks.push(BlockSpec { cell_id: Digest::from_hex(p[1])?, id: text_field(p[2])?, repetition: p[3].parse().map_err(|_| invalid("invalid repetition"))?, fault_identity: text_field(p[4])? }); }
        let thresholds_count = take_count(&lines, &mut at, "thresholds")?;
        let mut thresholds = Vec::new();
        for _ in 0..thresholds_count { let p = fields(&lines, &mut at, "threshold", 7)?; thresholds.push(Threshold { id: text_field(p[1])?, cell_id: Digest::from_hex(p[2])?, metric: text_field(p[3])?, aggregate: Aggregate::parse(p[4])?, operator: Operator::parse(p[5])?, value: p[6].parse().map_err(|_| invalid("invalid threshold value"))? }); }
        let claims_count = take_count(&lines, &mut at, "claims")?;
        let mut claims = Vec::new();
        for _ in 0..claims_count { let p = fields(&lines, &mut at, "claim", 2)?; claims.push(text_field(p[1])?); }
        let manifest_line = fields(&lines, &mut at, "manifest_sha256", 2)?;
        let stored_manifest = Digest::from_hex(manifest_line[1])?;
        let manifest = Manifest { protocol_sha256: protocol, preregistration_sha256: prereg, sealed_at, scored_results_not_before: not_before, observed_at, repetitions, bootstrap_seed: bootstrap, practical_margin_ppm: margin, systems, cells, blocks, thresholds, claims };
        if manifest_digest(&manifest) != stored_manifest { return Err(integrity("manifest checksum mismatch")); }
        let samples_count = take_count(&lines, &mut at, "samples")?;
        let mut samples = Vec::new();
        for _ in 0..samples_count {
            let p = fields(&lines, &mut at, "sample", 17)?;
            let metrics = parse_metrics(p[13])?;
            if p[14] != "v1" || p[15] != "raw" || p[16] != "canonical" { return Err(invalid("sample record markers are not canonical")); }
            let sample = Sample { run_id: Digest::from_hex(p[1])?, cell_id: Digest::from_hex(p[2])?, system: text_field(p[3])?, block_id: text_field(p[4])?, status: SampleStatus::parse(p[5])?, correctness: match p[6] { "true" => true, "false" => false, _ => return Err(invalid("invalid correctness flag")) }, durability_profile: text_field(p[7])?, observed_at: p[8].parse().map_err(|_| invalid("invalid sample timestamp"))?, raw_outcome: unhex(p[9])?, parser_input: unhex(p[11])?, metrics };
            let raw_digest = Digest::from_hex(p[10])?; let parser_digest = Digest::from_hex(p[12])?;
            if sample.raw_sha256() != raw_digest { return Err(integrity(format!("raw outcome checksum mismatch for {}", sample.run_id))); }
            if sample.parser_input_sha256() != parser_digest { return Err(integrity(format!("parser input checksum mismatch for {}", sample.run_id))); }
            samples.push(sample);
        }
        if at != lines.len() - 1 { return Err(invalid("unexpected record after samples")); }
        let bundle = Bundle { manifest, samples };
        if bundle.to_bytes() != bytes { return Err(integrity("bundle is not canonical")); }
        Ok(bundle)
    }
}

fn bundle_bytes(bundle: &Bundle, with_checksum: bool) -> Vec<u8> {
    let mut out = String::from("HFS_COMMUNITY_EVIDENCE_V1\n");
    write_manifest_records(&bundle.manifest, &mut out, true);
    out.push_str(&format!("manifest_sha256\t{}\n", manifest_digest(&bundle.manifest)));
    let mut samples: Vec<_> = bundle.samples.iter().collect(); samples.sort_by_key(|s| s.run_id);
    out.push_str(&format!("samples\t{}\n", samples.len()));
    for sample in samples { write_sample(sample, &mut out); }
    if with_checksum { out.push_str(&format!("bundle_sha256\t{}\n", sha256(out.as_bytes()))); }
    out.into_bytes()
}

fn write_manifest_records(manifest: &Manifest, out: &mut String, counts: bool) {
    out.push_str(&format!("protocol_sha256\t{}\npreregistration_sha256\t{}\nsealed_at\t{}\nscored_results_not_before\t{}\nobserved_at\t{}\nrepetitions\t{}\nbootstrap\t{}\nmargin_ppm\t{}\n", manifest.protocol_sha256, manifest.preregistration_sha256, manifest.sealed_at, manifest.scored_results_not_before, manifest.observed_at, manifest.repetitions, manifest.bootstrap_seed, manifest.practical_margin_ppm));
    if counts { out.push_str(&format!("systems\t{}\n", manifest.systems.len())); } else { out.push_str(&format!("systems\t{}\n", manifest.systems.len())); }
    for system in &manifest.systems { out.push_str(&format!("system\t{}\t{}\n", system.id, system.role.as_str())); }
    out.push_str(&format!("cells\t{}\n", manifest.cells.len()));
    for cell in &manifest.cells { out.push_str(&format!("cell\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n", cell.id, cell.topology, cell.storage_count, cell.workload, cell.workload_class.as_str(), cell.cache_state, cell.condition, cell.direction.as_str(), cell.primary_metric)); }
    out.push_str(&format!("blocks\t{}\n", manifest.blocks.len()));
    for block in &manifest.blocks { out.push_str(&format!("block\t{}\t{}\t{}\t{}\n", block.cell_id, block.id, block.repetition, block.fault_identity)); }
    out.push_str(&format!("thresholds\t{}\n", manifest.thresholds.len()));
    for threshold in &manifest.thresholds { out.push_str(&format!("threshold\t{}\t{}\t{}\t{}\t{}\t{}\n", threshold.id, threshold.cell_id, threshold.metric, threshold.aggregate.as_str(), threshold.operator.as_str(), threshold.value)); }
    out.push_str(&format!("claims\t{}\n", manifest.claims.len()));
    for claim in &manifest.claims { out.push_str(&format!("claim\t{}\n", claim)); }
}

fn write_sample(sample: &Sample, out: &mut String) {
    let metrics = sample.metrics.iter().map(|(name, value)| format!("{name}={value}")).collect::<Vec<_>>().join(",");
    let fields = [sample.run_id.to_string(), sample.cell_id.to_string(), sample.system.clone(),
        sample.block_id.clone(), sample.status.as_str().into(), sample.correctness.to_string(),
        sample.durability_profile.clone(), sample.observed_at.to_string(), hex(&sample.raw_outcome),
        sample.raw_sha256().to_string(), hex(&sample.parser_input), sample.parser_input_sha256().to_string(),
        metrics, "v1".into(), "raw".into(), "canonical".into()];
    out.push_str("sample\t"); out.push_str(&fields.join("\t")); out.push('\n');
}

fn text_field(value: &str) -> Result<String, AnalysisError> { if value.is_empty() || value.contains(['\t', '\n', '\r']) { Err(invalid("text field is empty or contains a line delimiter")) } else { Ok(value.to_string()) } }
fn fields<'a>(lines: &[&'a str], at: &mut usize, tag: &str, count: usize) -> Result<Vec<&'a str>, AnalysisError> { let line = lines.get(*at).ok_or_else(|| invalid(format!("missing {tag} record")))?; *at += 1; let parts: Vec<_> = line.split('\t').collect(); if parts.len() != count || parts[0] != tag { return Err(invalid(format!("malformed {tag} record"))); } Ok(parts) }
fn take_digest(lines: &[&str], at: &mut usize, tag: &str) -> Result<Digest, AnalysisError> { Ok(Digest::from_hex(fields(lines, at, tag, 2)?[1])?) }
fn take_u64(lines: &[&str], at: &mut usize, tag: &str) -> Result<u64, AnalysisError> { fields(lines, at, tag, 2)?[1].parse().map_err(|_| invalid(format!("invalid {tag}"))) }
fn take_u32(lines: &[&str], at: &mut usize, tag: &str) -> Result<u32, AnalysisError> { fields(lines, at, tag, 2)?[1].parse().map_err(|_| invalid(format!("invalid {tag}"))) }
fn take_count(lines: &[&str], at: &mut usize, tag: &str) -> Result<usize, AnalysisError> { let value = take_u64(lines, at, tag)?; usize::try_from(value).map_err(|_| invalid("record count exceeds platform size")) }
fn parse_metrics(value: &str) -> Result<BTreeMap<String, u64>, AnalysisError> {
    let mut result = BTreeMap::new();
    for item in value.split(',') { let mut pair = item.split('='); let name = pair.next().ok_or_else(|| invalid("malformed metric"))?; let number = pair.next().ok_or_else(|| invalid("malformed metric"))?; if pair.next().is_some() || !REQUIRED_METRICS.contains(&name) || result.insert(name.to_string(), number.parse().map_err(|_| invalid("metric is not an integer"))?).is_some() { return Err(invalid("metric set is malformed")); } }
    Ok(result)
}

fn expected_systems() -> [(&'static str, SystemRole); 5] {
    [("harnessfs-community", SystemRole::Candidate), ("local-nvme", SystemRole::HardwareCeiling),
     ("nfsv4.2", SystemRole::DistributedCompetitor), ("beegfs", SystemRole::DistributedCompetitor),
     ("cephfs", SystemRole::DistributedCompetitor)]
}

fn issue(issues: &mut Vec<CompletenessIssue>, kind: &str, key: impl Into<String>, detail: impl Into<String>) {
    issues.push(CompletenessIssue { kind: kind.into(), key: key.into(), detail: detail.into() });
}

fn sample_key(sample: &Sample) -> String { format!("{}:{}:{}", sample.system, sample.cell_id, sample.block_id) }
fn valid_metric_set(sample: &Sample) -> bool {
    sample.metrics.len() == REQUIRED_METRICS.len() && REQUIRED_METRICS.iter().all(|name| sample.metrics.contains_key(*name))
}

fn validate_manifest(manifest: &Manifest, anchor: &TrustAnchor, issues: &mut Vec<CompletenessIssue>) {
    if manifest.protocol_sha256 != anchor.protocol_sha256 { issue(issues, "protocol_changed", "protocol_sha256", "evidence is not bound to the sealed protocol"); }
    if manifest.preregistration_sha256 != anchor.preregistration_sha256 { issue(issues, "preregistration_changed", "preregistration_sha256", "run preregistration digest differs from the trusted seal"); }
    if manifest.protocol_sha256.to_hex() != SEALED_PROTOCOL_SHA256 { issue(issues, "protocol_changed", "protocol_sha256", "protocol digest is not the immutable community seal"); }
    if manifest.sealed_at >= manifest.scored_results_not_before { issue(issues, "protocol_changed", "timestamp_order", "scored results must be strictly after the protocol seal"); }
    if manifest.observed_at < manifest.scored_results_not_before { issue(issues, "post_result_protocol_change", "observed_at", "result was observed before scored_results_not_before"); }
    if manifest.bootstrap_seed == 0 { issue(issues, "invalid_oracle", "bootstrap_seed", "bootstrap seed must be non-zero"); }
    if manifest.repetitions == 0 { issue(issues, "incomplete", "repetitions", "at least one independently reset block is required"); }
    if manifest.practical_margin_ppm != 50_000 { issue(issues, "protocol_changed", "practical_margin", "practical margin must remain the sealed 0.05"); }
    if manifest.cells.is_empty() { issue(issues, "incomplete", "cells", "the evidence matrix must contain at least one cell"); }
    if manifest.systems.len() != expected_systems().len() { issue(issues, "altered_systems", "systems", "the sealed five-system order is required"); }
    for (index, (id, role)) in expected_systems().iter().enumerate() {
        match manifest.systems.get(index) {
            Some(system) if system.id == *id && system.role == *role => {},
            _ => issue(issues, "altered_systems", index.to_string(), format!("expected {id} with role {}", role.as_str())),
        }
    }
    let mut cell_ids = BTreeSet::new();
    for cell in &manifest.cells {
        if !cell_ids.insert(cell.id) { issue(issues, "duplicate_cell", cell.id.to_hex(), "cell identity occurs more than once"); }
        if cell.id != cell.derived_id() { issue(issues, "altered_cell", cell.id.to_hex(), "cell id does not match its canonical axes"); }
        let expected_count = match cell.topology.as_str() { "community-2-storage" => Some(2), "community-3-storage" => Some(3), "community-4-storage" => Some(4), _ => None };
        if expected_count != Some(cell.storage_count) { issue(issues, "altered_cell", cell.id.to_hex(), "topology and storage count do not match the sealed topology set"); }
        if !matches!(cell.cache_state.as_str(), "cold" | "warm") { issue(issues, "altered_cell", cell.id.to_hex(), "cache state is not a sealed axis"); }
        if !matches!(cell.condition.as_str(), "healthy" | "one-storage-failure" | "repair" | "scrub") { issue(issues, "altered_cell", cell.id.to_hex(), "condition is not a sealed axis"); }
        if !REQUIRED_METRICS.contains(&cell.primary_metric.as_str()) { issue(issues, "unsupported_claim", cell.id.to_hex(), "primary metric is not in the sealed metric set"); }
    }
    if manifest.cells.windows(2).any(|pair| pair[0].id > pair[1].id) { issue(issues, "altered_cells", "order", "cells must use canonical digest order"); }
    let cell_set: BTreeSet<_> = manifest.cells.iter().map(|c| c.id).collect();
    let mut block_ids = BTreeSet::new();
    for block in &manifest.blocks {
        if !cell_set.contains(&block.cell_id) { issue(issues, "altered_block", block.id.clone(), "block references an unknown cell"); }
        if !block_ids.insert((block.cell_id, block.id.clone())) { issue(issues, "duplicate_repetition", block.id.clone(), "paired block occurs more than once"); }
        if block.id != block.derived_id().to_hex() { issue(issues, "altered_repetition", block.id.clone(), "block id does not match repetition and fault identity"); }
    }
    for cell in &manifest.cells {
        let cell_blocks: Vec<_> = manifest.blocks.iter().filter(|b| b.cell_id == cell.id).collect();
        if cell_blocks.len() < manifest.repetitions as usize { issue(issues, "incomplete", cell.id.to_hex(), "each cell must retain every reset repetition"); }
        for repetition in 0..manifest.repetitions { if !cell_blocks.iter().any(|b| b.repetition == repetition) { issue(issues, "missing_repetition", format!("{}:{repetition}", cell.id), "reset repetition is missing"); } }
    }
    let mut threshold_ids = BTreeSet::new();
    for threshold in &manifest.thresholds {
        if !threshold_ids.insert(threshold.id.clone()) { issue(issues, "duplicate_threshold", threshold.id.clone(), "threshold occurs more than once"); }
        if !cell_set.contains(&threshold.cell_id) || !REQUIRED_METRICS.contains(&threshold.metric.as_str()) { issue(issues, "unsupported_threshold", threshold.id.clone(), "threshold target is not a sealed cell/metric"); }
    }
    let allowed = ["qualified:distributed-performance", "qualified:design-thresholds", "diagnostic:local-nvme-ceiling"];
    for claim in &manifest.claims { if !allowed.contains(&claim.as_str()) { issue(issues, "unsupported_claim", claim.clone(), "claim is not defined by the sealed oracle"); } }
    if !manifest.claims.iter().any(|c| c == "qualified:distributed-performance") { issue(issues, "unsupported_claim", "qualified:distributed-performance", "distributed performance claim is not explicitly registered"); }
}

fn metric_summary(cell_id: Digest, system: &str, samples: &[&Sample]) -> CellSummary {
    let metrics = REQUIRED_METRICS.iter().map(|metric| {
        let values: Vec<u64> = samples.iter().filter_map(|s| s.metrics.get(*metric).copied()).collect();
        let mut sorted = values.clone(); sorted.sort_unstable();
        let percentile = |p: f64| -> u64 { let rank = (p * sorted.len() as f64).ceil() as usize; sorted[rank.saturating_sub(1).min(sorted.len() - 1)] };
        MetricSummary { metric: (*metric).into(), mean: values.iter().map(|v| *v as f64).sum::<f64>() / values.len() as f64,
            p50: percentile(0.50), p95: percentile(0.95), p99: percentile(0.99), max: *sorted.last().unwrap() }
    }).collect();
    CellSummary { cell_id, system: system.into(), metrics }
}

#[derive(Clone, Copy)]
struct SplitMix64(u64);
impl SplitMix64 { fn next(&mut self) -> u64 { self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15); let mut z=self.0; z=(z^(z>>30)).wrapping_mul(0xbf58476d1ce4e5b9); z=(z^(z>>27)).wrapping_mul(0x94d049bb133111eb); z^(z>>31) } }
fn seed_for(seed: u64, fields: &[&str]) -> u64 { let seed_text = seed.to_string(); let mut all = fields.to_vec(); all.push(&seed_text); u64::from_be_bytes(field_digest("hfs-community-bootstrap-v1", &all).0[..8].try_into().unwrap()) }
fn unbiased_index(generator: &mut SplitMix64, bound: usize) -> usize {
    let bound = bound as u64; let threshold = bound.wrapping_neg() % bound;
    loop { let candidate = generator.next(); if candidate >= threshold { return (candidate % bound) as usize; } }
}
fn ci_bounds(values: &mut [f64]) -> (f64, f64) { values.sort_by(|a,b| a.partial_cmp(b).unwrap()); let lower=(0.025 * values.len() as f64).floor() as usize; let upper=(0.975 * values.len() as f64).ceil() as usize - 1; (values[lower], values[upper]) }

/// Paired percentile bootstrap from the sealed protocol.  The same sampled
/// index is applied to both systems; no unpaired or analytic interval is used.
pub fn paired_bootstrap_ci(harnessfs: &[u64], competitor: &[u64], direction: Direction, seed: u64, margin: f64) -> Result<(f64, f64, f64, String), AnalysisError> {
    if harnessfs.len() != competitor.len() || harnessfs.is_empty() { return Err(invalid("paired bootstrap requires equal non-empty samples")); }
    if !margin.is_finite() || margin <= 0.0 { return Err(invalid("practical margin must be finite and positive")); }
    if harnessfs.iter().chain(competitor).any(|value| *value == 0) {
        return Err(invalid("competitive samples must be strictly positive"));
    }
    let mut effects = Vec::with_capacity(BOOTSTRAP_RESAMPLES); let mut rng = SplitMix64(seed);
    for _ in 0..BOOTSTRAP_RESAMPLES {
        let mut left=0f64; let mut right=0f64;
        for _ in 0..harnessfs.len() { let index=unbiased_index(&mut rng, harnessfs.len()); left += harnessfs[index] as f64; right += competitor[index] as f64; }
        let effect = match direction { Direction::Lower => right / left - 1.0, Direction::Higher => left / right - 1.0 };
        if !effect.is_finite() { return Err(invalid("bootstrap produced a non-finite effect")); }
        effects.push(effect);
    }
    let point = match direction { Direction::Lower => competitor.iter().map(|v|*v as f64).sum::<f64>() / harnessfs.iter().map(|v|*v as f64).sum::<f64>() - 1.0,
        Direction::Higher => harnessfs.iter().map(|v|*v as f64).sum::<f64>() / competitor.iter().map(|v|*v as f64).sum::<f64>() - 1.0 };
    let (lower, upper) = ci_bounds(&mut effects);
    let label = if lower > margin { "harnessfs_superior" } else if upper < -margin { "harnessfs_regression" } else if lower >= -margin && upper <= margin { "tie" } else { "inconclusive" };
    Ok((point, lower, upper, label.into()))
}

fn paired_ratio(samples: &[(&Sample, &Sample)], metric: &str, direction: Direction) -> f64 {
    let left: f64 = samples.iter().map(|(h,_c)| h.metrics[metric] as f64).sum();
    let right: f64 = samples.iter().map(|(_h,c)| c.metrics[metric] as f64).sum();
    match direction { Direction::Lower => right / left, Direction::Higher => left / right }
}

fn composite_ci(groups: &[(&CellSpec, Vec<(&Sample, &Sample)>)], seed: u64) -> (f64, f64, f64) {
    let point = groups.iter().map(|(cell,pairs)| paired_ratio(pairs, &cell.primary_metric, cell.direction).ln()).sum::<f64>() / groups.len() as f64;
    let point = point.exp();
    let mut values = Vec::with_capacity(BOOTSTRAP_RESAMPLES);
    for draw in 0..BOOTSTRAP_RESAMPLES {
        let mut logarithms = Vec::new();
        for (cell, pairs) in groups {
            let mut rng = SplitMix64(seed_for(seed.wrapping_add(draw as u64), &[&cell.id.to_hex()]));
            let mut h=0f64; let mut c=0f64;
            for _ in 0..pairs.len() {
                let i=unbiased_index(&mut rng, pairs.len());
                h += pairs[i].0.metrics[&cell.primary_metric] as f64;
                c += pairs[i].1.metrics[&cell.primary_metric] as f64;
            }
            let ratio = match cell.direction { Direction::Lower => c / h, Direction::Higher => h / c };
            logarithms.push(ratio.ln());
        }
        values.push((logarithms.iter().sum::<f64>() / logarithms.len() as f64).exp());
    }
    let (lower, upper)=ci_bounds(&mut values); (point,lower,upper)
}

fn fmt_num(value: f64) -> String { format!("{value:.9}") }
fn visible(bytes: &[u8]) -> String { bytes.iter().map(|b| match b { b'\\' => "\\\\".into(), b'|' => "\\|".into(), b'\n' => "\\n".into(), b'\r' => "\\r".into(), b'\t' => "\\t".into(), 0x20..=0x7e => (*b as char).to_string(), _ => format!("\\x{b:02x}") }).collect() }

/// Analyze a parsed bundle.  Envelope checksum failures are returned as an
/// error by `Bundle::from_bytes`; semantic incompleteness is deliberately
/// represented in the report so failed raw outcomes remain publishable.
pub fn analyze(bundle: &Bundle, anchor: &TrustAnchor) -> Report {
    let bundle_sha = bundle_digest(bundle);
    let manifest_sha = manifest_digest(&bundle.manifest);
    let mut issues = Vec::new();
    validate_manifest(&bundle.manifest, anchor, &mut issues);
    let systems: BTreeMap<_, _> = bundle.manifest.systems.iter().map(|s| (s.id.as_str(), s.role)).collect();
    let cells: BTreeMap<_, _> = bundle.manifest.cells.iter().map(|c| (c.id, c)).collect();
    let blocks: BTreeMap<_, _> = bundle.manifest.blocks.iter().map(|b| ((b.cell_id, b.id.as_str()), b)).collect();
    let mut seen = BTreeSet::new();
    let mut valid_samples: BTreeMap<(String, Digest), Vec<&Sample>> = BTreeMap::new();
    for sample in &bundle.samples {
        let key = sample_key(sample);
        if !seen.insert(key.clone()) { issue(&mut issues, "duplicate_run", key.clone(), "run identity occurs more than once"); }
        if sample.run_id != sample.derived_run_id() { issue(&mut issues, "altered_run", key.clone(), "run id does not match its paired axes"); }
        let cell = cells.get(&sample.cell_id);
        if cell.is_none() { issue(&mut issues, "altered_cell", key.clone(), "sample references an unknown cell"); }
        if !systems.contains_key(sample.system.as_str()) { issue(&mut issues, "altered_systems", key.clone(), "sample references an unknown system"); }
        if !blocks.contains_key(&(sample.cell_id, sample.block_id.as_str())) { issue(&mut issues, "altered_repetition", key.clone(), "sample references an unknown paired block"); }
        if sample.observed_at < bundle.manifest.scored_results_not_before { issue(&mut issues, "post_result_protocol_change", key.clone(), "sample timestamp predates the sealed result window"); }
        if sample.observed_at > bundle.manifest.observed_at { issue(&mut issues, "future_observation", key.clone(), "sample timestamp is later than the manifest observation boundary"); }
        if !valid_metric_set(sample) { issue(&mut issues, "missing_metric", key.clone(), "all required metrics must be present exactly once"); }
        match sample.status { SampleStatus::Completed if sample.correctness => {}, SampleStatus::Completed => issue(&mut issues, "correctness_failure", key.clone(), "failed correctness outcome is retained and blocks release"), _ => issue(&mut issues, "failed_run", key.clone(), format!("{} outcome is retained and blocks release", sample.status.as_str())) }
        if sample.system != "local-nvme" && sample.durability_profile != STABLE_DURABILITY { issue(&mut issues, "durability_mismatch", key.clone(), "distributed systems must acknowledge stable all-required-members durability"); }
        if sample.system == "local-nvme" && (sample.durability_profile == STABLE_DURABILITY || !sample.durability_profile.starts_with("local-")) { issue(&mut issues, "local_nvme_durability_mislabel", key.clone(), "single-host local NVMe must use an explicit local durability label"); }
        if sample.raw_outcome.is_empty() { issue(&mut issues, "missing_raw_outcome", key.clone(), "raw outcome bytes must remain visible"); }
        if sample.parser_input.is_empty() { issue(&mut issues, "missing_parser_input", key.clone(), "parser input bytes must remain visible"); }
        if sample.status == SampleStatus::Completed && sample.correctness && valid_metric_set(sample) && cell.is_some() && systems.contains_key(sample.system.as_str()) {
            valid_samples.entry((sample.system.clone(), sample.cell_id)).or_default().push(sample);
        }
    }
    for system in &bundle.manifest.systems {
        for cell in &bundle.manifest.cells {
            for block in bundle.manifest.blocks.iter().filter(|b| b.cell_id == cell.id) {
                let key = format!("{}:{}:{}", system.id, cell.id, block.id);
                if !seen.contains(&key) { issue(&mut issues, "missing_run", key, "every system/cell/paired block must be present; imputation is forbidden"); }
            }
        }
    }
    let mut summaries = Vec::new();
    for ((system, cell_id), samples) in &valid_samples {
        let expected = bundle.manifest.blocks.iter().filter(|b| b.cell_id == *cell_id).count();
        if samples.len() == expected { summaries.push(metric_summary(*cell_id, system, samples)); }
        else { issue(&mut issues, "missing_repetition", format!("{system}:{cell_id}"), "an aggregate cannot be computed from an incomplete paired block set"); }
    }
    summaries.sort_by_key(|s| (s.cell_id, s.system.clone()));
    let summary_map: BTreeMap<_, _> = summaries.iter().map(|s| ((s.system.as_str(), s.cell_id), s)).collect();
    let mut comparisons = Vec::new();
    for cell in &bundle.manifest.cells {
        let hfs = valid_samples.get(&("harnessfs-community".into(), cell.id));
        if hfs.is_none() { continue; }
        for competitor in bundle.manifest.systems.iter().filter(|s| s.role == SystemRole::DistributedCompetitor) {
            let other = valid_samples.get(&(competitor.id.clone(), cell.id));
            if other.is_none() { issue(&mut issues, "missing_competitor", format!("{}:{}", competitor.id, cell.id), "distributed competitor is required"); continue; }
            let mut paired = Vec::new();
            let by_block: BTreeMap<_, _> = other.unwrap().iter().map(|s| (s.block_id.as_str(), *s)).collect();
            for sample in hfs.unwrap() { if let Some(c) = by_block.get(sample.block_id.as_str()) { paired.push((*sample, *c)); } }
            if paired.len() != hfs.unwrap().len() { issue(&mut issues, "missing_repetition", format!("{}:{}", competitor.id, cell.id), "paired comparison has unmatched blocks"); continue; }
            let left: Vec<_> = paired.iter().map(|(h,_)| h.metrics[&cell.primary_metric]).collect(); let right: Vec<_> = paired.iter().map(|(_,c)| c.metrics[&cell.primary_metric]).collect();
            match paired_bootstrap_ci(&left, &right, cell.direction, bundle.manifest.bootstrap_seed, bundle.manifest.practical_margin_ppm as f64 / 1_000_000.0) {
                Ok((ratio, lo, hi, label)) => comparisons.push(PairedComparison { cell_id: cell.id, competitor: competitor.id.clone(), ratio: ratio + 1.0, ci_lower: lo + 1.0, ci_upper: hi + 1.0, label }),
                Err(error) => issue(&mut issues, "invalid_bootstrap", format!("{}:{}", competitor.id, cell.id), error.to_string()),
            }
        }
    }
    comparisons.sort_by_key(|c| (c.cell_id, c.competitor.clone()));
    let mut thresholds = Vec::new();
    for threshold in &bundle.manifest.thresholds {
        let observed = summary_map.get(&("harnessfs-community", threshold.cell_id)).and_then(|summary| summary.metrics.iter().find(|m| m.metric == threshold.metric)).and_then(|metric| aggregate_from_summary(metric, threshold.aggregate));
        let pass = observed.map(|value| match threshold.operator { Operator::Lte => value <= threshold.value as f64, Operator::Gte => value >= threshold.value as f64 }).unwrap_or(false);
        if observed.is_none() { issue(&mut issues, "missing_threshold_input", threshold.id.clone(), "threshold has no complete candidate summary"); }
        thresholds.push(ThresholdResult { id: threshold.id.clone(), observed, pass });
    }
    thresholds.sort_by_key(|t| t.id.clone());
    let real_cells: Vec<_> = bundle.manifest.cells.iter().filter(|c| c.workload_class == WorkloadClass::Real).collect();
    let mut composites = Vec::new();
    for competitor in bundle.manifest.systems.iter().filter(|s| s.role == SystemRole::DistributedCompetitor) {
        let mut groups = Vec::new();
        for cell in &real_cells {
            let h = valid_samples.get(&("harnessfs-community".into(), cell.id)); let c = valid_samples.get(&(competitor.id.clone(), cell.id));
            if let (Some(h), Some(c)) = (h, c) {
                let cmap: BTreeMap<_, _> = c.iter().map(|s| (s.block_id.as_str(), *s)).collect(); let pairs: Vec<_> = h.iter().filter_map(|s| cmap.get(s.block_id.as_str()).map(|x| (*s, *x))).collect();
                if pairs.len() == h.len() { groups.push((*cell, pairs)); }
            }
        }
        if groups.len() != real_cells.len() {
            issue(&mut issues, "missing_composite_input", competitor.id.clone(), "all real workloads are required for the composite");
            // Keep a deterministic row for every distributed competitor even
            // when its oracle cannot be evaluated.  A missing input is a
            // failed release gate, never an omitted result.
            composites.push(Composite { competitor: competitor.id.clone(), ratio: 0.0, ci_lower: 0.0, ci_upper: 0.0, pass: false });
            continue;
        }
        let (ratio, lo, hi) = composite_ci(&groups, bundle.manifest.bootstrap_seed ^ field_digest("competitor", &[&competitor.id]).0[0] as u64);
        let threshold = match competitor.id.as_str() { "nfsv4.2" => 1.10, _ => 1.00 };
        let at_least_one = comparisons.iter().filter(|c| c.competitor == competitor.id && real_cells.iter().any(|cell| cell.id == c.cell_id)).any(|c| c.ci_lower >= 1.15);
        let pass = lo >= threshold && at_least_one && real_cells.iter().all(|cell| {
            comparisons.iter().find(|c| c.competitor == competitor.id && c.cell_id == cell.id)
                .map(|c| c.ratio >= 0.80).unwrap_or(false)
        });
        composites.push(Composite { competitor: competitor.id.clone(), ratio, ci_lower: lo, ci_upper: hi, pass });
    }
    composites.sort_by_key(|c| c.competitor.clone());
    let pass = issues.is_empty() && thresholds.iter().all(|t| t.pass) && composites.iter().all(|c| c.pass) && !comparisons.iter().any(|c| c.label == "harnessfs_regression");
    let mut report = Report { bundle_sha256: bundle_sha, manifest_sha256: manifest_sha, issues, claims: bundle.manifest.claims.clone(), summaries, comparisons, composites, thresholds, pass, markdown: String::new() };
    report.markdown = render_public_report(&report, bundle);
    report
}

fn aggregate_from_summary(summary: &MetricSummary, aggregate: Aggregate) -> Option<f64> { Some(match aggregate { Aggregate::Mean => summary.mean, Aggregate::Max => summary.max as f64, Aggregate::P50 => summary.p50 as f64, Aggregate::P95 => summary.p95 as f64, Aggregate::P99 => summary.p99 as f64 }) }

pub fn render_public_report(report: &Report, bundle: &Bundle) -> String {
    let mut out = String::new();
    out.push_str("# HarnessFS Community Benchmark Evidence\n\n");
    out.push_str("This report is reproducible from the checksum-bound evidence bundle. No aggregate replaces a raw outcome.\n\n");
    out.push_str(&format!("- Schema: `{SCHEMA_VERSION}`\n- Evidence bundle SHA-256: `{}`\n- Manifest SHA-256: `{}`\n- Sealed protocol SHA-256: `{}`\n- Decision: **{}**\n\n", report.bundle_sha256, report.manifest_sha256, bundle.manifest.protocol_sha256, if report.pass { "PASS" } else { "FAIL" }));
    out.push_str("Local NVMe is a single-host hardware ceiling and is excluded from distributed competitive wins; its durability label is shown, never inferred.\n\n");
    out.push_str("## Claims\n\n");
    for claim in &report.claims { out.push_str(&format!("- `{claim}`\n")); }
    if report.claims.is_empty() { out.push_str("- (none)\n"); }
    out.push_str("\n## Completeness and retained outcomes\n\n");
    if report.issues.is_empty() { out.push_str("No completeness, protocol, correctness, durability, or oracle issues.\n\n"); }
    else { out.push_str("| kind | key | detail |\n|---|---|---|\n"); for i in &report.issues { out.push_str(&format!("| `{}` | `{}` | {} |\n", i.kind, i.key, i.detail)); } out.push('\n'); }
    out.push_str("Every raw outcome, parser input, digest, status, and metric remains visible below.\n\n| run | system | cell | block | status | correctness | durability | raw outcome | parser input | metrics |\n|---|---|---|---|---|---|---|---|---|---|\n");
    let mut samples: Vec<_> = bundle.samples.iter().collect(); samples.sort_by_key(|s| s.run_id);
    for s in samples { let metrics=REQUIRED_METRICS.iter().map(|m| format!("{}={}",m,s.metrics.get(*m).copied().unwrap_or(0))).collect::<Vec<_>>().join(","); out.push_str(&format!("| `{}` | `{}` | `{}` | `{}` | `{}` | `{}` | `{}` | `{}` (`{}`) | `{}` (`{}`) | `{}` |\n", s.run_id,s.system,s.cell_id,s.block_id,s.status.as_str(),s.correctness,s.durability_profile,visible(&s.raw_outcome),s.raw_sha256(),visible(&s.parser_input),s.parser_input_sha256(),metrics)); }
    out.push_str("\n## Metric summaries\n\n| cell | system | metric | mean | p50 | p95 | p99 | max |\n|---|---|---|---:|---:|---:|---:|---:|\n");
    for summary in &report.summaries { for metric in &summary.metrics { out.push_str(&format!("| `{}` | `{}` | `{}` | {} | {} | {} | {} | {} |\n",summary.cell_id,summary.system,metric.metric,fmt_num(metric.mean),metric.p50,metric.p95,metric.p99,metric.max)); } }
    out.push_str("\n## Paired 95% intervals (competitor / HarnessFS, or the higher-is-better inverse)\n\n| cell | competitor | point ratio | CI lower | CI upper | practical label |\n|---|---|---:|---:|---:|---|\n");
    for c in &report.comparisons { out.push_str(&format!("| `{}` | `{}` | {} | {} | {} | `{}` |\n",c.cell_id,c.competitor,fmt_num(c.ratio),fmt_num(c.ci_lower),fmt_num(c.ci_upper),c.label)); }
    out.push_str("\n## Threshold oracle\n\n| threshold | observed | pass |\n|---|---:|---|\n");
    for t in &report.thresholds { out.push_str(&format!("| `{}` | {} | {} |\n",t.id,t.observed.map(fmt_num).unwrap_or_else(|| "missing".into()),t.pass)); }
    out.push_str("\n## Composite release oracle\n\n| competitor | point ratio | CI lower | CI upper | pass |\n|---|---:|---:|---:|---|\n");
    for c in &report.composites { out.push_str(&format!("| `{}` | {} | {} | {} | {} |\n",c.competitor,fmt_num(c.ratio),fmt_num(c.ci_lower),fmt_num(c.ci_upper),c.pass)); }
    let checksum = sha256(out.as_bytes()); out.push_str(&format!("\nReport SHA-256: `{checksum}`\n")); out
}

pub fn validate_report(markdown: &str) -> Result<(), AnalysisError> {
    let marker = "\nReport SHA-256: `"; let start = markdown.rfind(marker).ok_or_else(|| invalid("report checksum marker is missing"))? + marker.len();
    let end = markdown[start..].find("`\n").ok_or_else(|| invalid("report checksum terminator is missing"))? + start;
    let stored = Digest::from_hex(&markdown[start..end])?;
    if sha256(markdown[..start-marker.len()].as_bytes()) != stored { return Err(integrity("public report checksum mismatch")); }
    if end + 2 != markdown.len() { return Err(invalid("report has trailing content after checksum")); }
    Ok(())
}

pub fn verify_bytes(bytes: &[u8], anchor: &TrustAnchor) -> Result<Report, AnalysisError> { Ok(analyze(&Bundle::from_bytes(bytes)?, anchor)) }
