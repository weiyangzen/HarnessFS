//! Deterministic, resumable Community benchmark runner kernel.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

pub const IDENTITY_ENCODING: &str = "hfs-case-v1-length-prefixed-utf8";
const JOURNAL_VERSION: u8 = 1;
const GENESIS_DIGEST: Digest = Digest([0; 32]);

#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Digest([u8; 32]);

impl Digest {
    pub fn from_hex(value: &str) -> Result<Self, RunnerError> {
        if value.len() != 64 {
            return Err(RunnerError::Malformed("digest must contain 64 hexadecimal characters".into()));
        }
        let mut bytes = [0; 32];
        for (index, output) in bytes.iter_mut().enumerate() {
            let begin = index * 2;
            *output = u8::from_str_radix(&value[begin..begin + 2], 16)
                .map_err(|_| RunnerError::Malformed("digest contains non-hexadecimal bytes".into()))?;
        }
        Ok(Self(bytes))
    }

    pub fn to_hex(self) -> String {
        let mut output = String::with_capacity(64);
        self.write_hex(&mut output);
        output
    }

    fn write_hex(self, output: &mut String) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut buf = [0u8; 64];
        for (i, byte) in self.0.iter().copied().enumerate() {
            buf[i * 2] = HEX[(byte >> 4) as usize];
            buf[i * 2 + 1] = HEX[(byte & 0x0f) as usize];
        }
        output.push_str(std::str::from_utf8(&buf).expect("ascii hex"));
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Cell {
    pub protocol_id: String,
    pub topology: String,
    pub storage_count: u32,
    pub system: String,
    pub workload: String,
    pub cache_state: String,
    pub condition: String,
    pub protection_profile: String,
    pub durability_profile: String,
    pub workload_class: WorkloadClass,
}

impl Cell {
    pub fn id(&self) -> Digest {
        let storage_count = self.storage_count.to_string();
        digest_fields(
            b"hfs-case-v1",
            [
                self.protocol_id.as_bytes(),
                self.topology.as_bytes(),
                storage_count.as_bytes(),
                self.system.as_bytes(),
                self.workload.as_bytes(),
                self.cache_state.as_bytes(),
                self.condition.as_bytes(),
                self.protection_profile.as_bytes(),
                self.durability_profile.as_bytes(),
            ],
        )
    }

    pub fn requires_fault_identities(&self) -> bool {
        matches!(self.condition.as_str(), "one-storage-failure" | "repair" | "scrub")
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum WorkloadClass {
    Micro,
    Real,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RunSpec {
    pub cell_id: Digest,
    pub repetition: u32,
    pub fault_identity: Option<String>,
}

impl RunSpec {
    pub fn id(&self) -> Digest {
        let repetition = self.repetition.to_be_bytes();
        digest_fields(
            b"hfs-run-v1",
            [
                &self.cell_id.0[..],
                &repetition[..],
                self.fault_identity.as_deref().unwrap_or("").as_bytes(),
            ],
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtocolPlan {
    pub cells: Vec<Cell>,
    pub runs: Vec<RunSpec>,
    pub schedule: Vec<Digest>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlanRules {
    pub micro_blocks: u32,
    pub real_repetitions: u32,
    pub fault_repetitions: u32,
    pub fault_identities_by_topology: BTreeMap<String, Vec<String>>,
    pub seed: u64,
}

impl PlanRules {
    pub fn validate(&self) -> Result<(), RunnerError> {
        if self.micro_blocks < 7 || self.real_repetitions < 10 || self.fault_repetitions < 5 {
            return Err(RunnerError::InvalidPlan("repetition minimum violates the sealed protocol".into()));
        }
        let mut qualified_identities = BTreeSet::new();
        for (topology, identities) in &self.fault_identities_by_topology {
            if topology.is_empty() || identities.is_empty() {
                return Err(RunnerError::InvalidPlan("topology fault-identity sets must be nonempty".into()));
            }
            let unique: BTreeSet<_> = identities.iter().collect();
            if unique.len() != identities.len() || identities.iter().any(String::is_empty) {
                return Err(RunnerError::InvalidPlan("fault identities must be nonempty and unique per topology".into()));
            }
            qualified_identities.extend(identities.iter().map(|identity| (topology, identity)));
        }
        if qualified_identities.len() < 5 {
            return Err(RunnerError::InvalidPlan("at least five topology-scoped fault identities are required".into()));
        }
        Ok(())
    }
}

pub fn expand_cells(
    protocol_id: &str,
    topologies: &[(String, u32)],
    systems: &[String],
    workloads: &[(String, WorkloadClass)],
    cache_states: &[String],
    conditions: &[String],
    protection_profile: &str,
    durability_profile: &str,
) -> Result<Vec<Cell>, RunnerError> {
    if protocol_id.is_empty()
        || protection_profile.is_empty()
        || durability_profile.is_empty()
        || topologies.is_empty()
        || systems.is_empty()
        || workloads.is_empty()
        || cache_states.is_empty()
        || conditions.is_empty()
    {
        return Err(RunnerError::InvalidPlan("every Cartesian axis and identity field is required".into()));
    }
    require_unique("topology", topologies.iter().map(|(name, _)| name.as_str()))?;
    if topologies.iter().any(|(_, storage_count)| !(2..=4).contains(storage_count)) {
        return Err(RunnerError::InvalidPlan("Community topology storage count must be two, three, or four".into()));
    }
    require_unique("system", systems.iter().map(String::as_str))?;
    require_unique("workload", workloads.iter().map(|(name, _)| name.as_str()))?;
    require_unique("cache state", cache_states.iter().map(String::as_str))?;
    require_unique("condition", conditions.iter().map(String::as_str))?;

    let mut cells = Vec::new();
    for (topology, storage_count) in topologies {
        for system in systems {
            for (workload, workload_class) in workloads {
                for cache_state in cache_states {
                    for condition in conditions {
                        cells.push(Cell {
                            protocol_id: protocol_id.into(),
                            topology: topology.clone(),
                            storage_count: *storage_count,
                            system: system.clone(),
                            workload: workload.clone(),
                            cache_state: cache_state.clone(),
                            condition: condition.clone(),
                            protection_profile: protection_profile.into(),
                            durability_profile: durability_profile.into(),
                            workload_class: *workload_class,
                        });
                    }
                }
            }
        }
    }
    cells.sort_by_key(Cell::id);
    let identities: BTreeSet<_> = cells.iter().map(Cell::id).collect();
    if identities.len() != cells.len() {
        return Err(RunnerError::InvalidPlan("stable cell identity collision".into()));
    }
    Ok(cells)
}

pub fn build_plan(cells: Vec<Cell>, rules: &PlanRules) -> Result<ProtocolPlan, RunnerError> {
    rules.validate()?;
    let mut keyed_cells: Vec<(Digest, Cell)> = cells.into_iter().map(|c| (c.id(), c)).collect();
    keyed_cells.sort_by(|a, b| a.0.cmp(&b.0));
    if keyed_cells.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(RunnerError::InvalidPlan("duplicate cell identity".into()));
    }
    let mut topology_counts = BTreeMap::new();
    for (_, cell) in &keyed_cells {
        if let Some(previous) = topology_counts.insert(cell.topology.clone(), cell.storage_count) {
            if previous != cell.storage_count {
                return Err(RunnerError::InvalidPlan("one topology cannot have multiple storage counts".into()));
            }
        }
    }
    if topology_counts.len() != rules.fault_identities_by_topology.len()
        || topology_counts.keys().any(|topology| !rules.fault_identities_by_topology.contains_key(topology))
    {
        return Err(RunnerError::InvalidPlan("fault identity sets must exactly match planned topologies".into()));
    }
    let mut sorted_identities: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for (topology, storage_count) in &topology_counts {
        let ids = &rules.fault_identities_by_topology[topology];
        if ids.len() != *storage_count as usize {
            return Err(RunnerError::InvalidPlan("every storage identity in each topology is required".into()));
        }
        let mut cloned = ids.clone();
        cloned.sort();
        sorted_identities.insert(topology.as_str(), cloned);
    }
    let mut keyed_runs: Vec<(Digest, RunSpec)> = Vec::new();
    for (cell_id, cell) in &keyed_cells {
        if cell.requires_fault_identities() {
            for fault_identity in &sorted_identities[cell.topology.as_str()] {
                for repetition in 0..rules.fault_repetitions {
                    let spec = RunSpec { cell_id: *cell_id, repetition, fault_identity: Some(fault_identity.clone()) };
                    keyed_runs.push((spec.id(), spec));
                }
            }
        } else {
            let count = match cell.workload_class {
                WorkloadClass::Micro => rules.micro_blocks,
                WorkloadClass::Real => rules.real_repetitions,
            };
            for repetition in 0..count {
                let spec = RunSpec { cell_id: *cell_id, repetition, fault_identity: None };
                keyed_runs.push((spec.id(), spec));
            }
        }
    }
    keyed_runs.sort_by(|a, b| a.0.cmp(&b.0));
    if keyed_runs.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(RunnerError::InvalidPlan("duplicate run identity".into()));
    }
    // Each independently reset repetition is its own randomized block.  Fault
    // identities remain distinct blocks so one failed device never changes the
    // order or membership of another device's repetitions.
    let mut blocks: BTreeMap<(bool, Option<String>, u32), Vec<Digest>> = BTreeMap::new();
    for (run_id, run) in &keyed_runs {
        blocks
            .entry((run.fault_identity.is_some(), run.fault_identity.clone(), run.repetition))
            .or_default()
            .push(*run_id);
    }
    let mut schedule = Vec::with_capacity(keyed_runs.len());
    for (block, mut run_ids) in blocks {
        run_ids.sort();
        let block_seed = rules.seed ^ block_seed(&block);
        deterministic_shuffle(&mut run_ids, block_seed);
        schedule.extend(run_ids);
    }
    let cells = keyed_cells.into_iter().map(|(_, c)| c).collect();
    let runs = keyed_runs.into_iter().map(|(_, r)| r).collect();
    Ok(ProtocolPlan { cells, runs, schedule })
}

fn require_unique<'a>(label: &str, values: impl Iterator<Item = &'a str>) -> Result<(), RunnerError> {
    let mut seen = BTreeSet::new();
    for value in values {
        if value.is_empty() || !seen.insert(value) {
            return Err(RunnerError::InvalidPlan(format!("{label} values must be nonempty and unique")));
        }
    }
    Ok(())
}

fn deterministic_shuffle(values: &mut [Digest], seed: u64) {
    let mut generator = SplitMix64(seed);
    for upper in (1..values.len()).rev() {
        let selected = unbiased_index(&mut generator, upper + 1);
        values.swap(upper, selected);
    }
}

fn block_seed(block: &(bool, Option<String>, u32)) -> u64 {
    let repetition = block.2.to_be_bytes();
    let digest = digest_fields(
        b"hfs-randomized-block-v1",
        [
            if block.0 { &b"fault"[..] } else { &b"healthy"[..] },
            block.1.as_deref().unwrap_or("").as_bytes(),
            &repetition[..],
        ],
    );
    u64::from_be_bytes(digest.0[..8].try_into().expect("eight digest bytes"))
}

fn unbiased_index(generator: &mut SplitMix64, bound: usize) -> usize {
    let bound = bound as u64;
    let threshold = bound.wrapping_neg() % bound;
    loop {
        let candidate = generator.next();
        if candidate >= threshold {
            return (candidate % bound) as usize;
        }
    }
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut value = self.0;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d049bb133111eb);
        value ^ (value >> 31)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Resources {
    pub slots: u32,
    pub cpu_cores: u32,
    pub memory_bytes: u64,
    pub scratch_bytes: u64,
    pub network_bits_per_second: u64,
    pub media_devices: u32,
}

impl Resources {
    fn checked_add(self, other: Self) -> Option<Self> {
        Some(Self {
            slots: self.slots.checked_add(other.slots)?,
            cpu_cores: self.cpu_cores.checked_add(other.cpu_cores)?,
            memory_bytes: self.memory_bytes.checked_add(other.memory_bytes)?,
            scratch_bytes: self.scratch_bytes.checked_add(other.scratch_bytes)?,
            network_bits_per_second: self.network_bits_per_second.checked_add(other.network_bits_per_second)?,
            media_devices: self.media_devices.checked_add(other.media_devices)?,
        })
    }

    fn checked_sub(self, other: Self) -> Option<Self> {
        Some(Self {
            slots: self.slots.checked_sub(other.slots)?,
            cpu_cores: self.cpu_cores.checked_sub(other.cpu_cores)?,
            memory_bytes: self.memory_bytes.checked_sub(other.memory_bytes)?,
            scratch_bytes: self.scratch_bytes.checked_sub(other.scratch_bytes)?,
            network_bits_per_second: self.network_bits_per_second.checked_sub(other.network_bits_per_second)?,
            media_devices: self.media_devices.checked_sub(other.media_devices)?,
        })
    }

    fn fits_within(self, ceiling: Self) -> bool {
        self.slots <= ceiling.slots
            && self.cpu_cores <= ceiling.cpu_cores
            && self.memory_bytes <= ceiling.memory_bytes
            && self.scratch_bytes <= ceiling.scratch_bytes
            && self.network_bits_per_second <= ceiling.network_bits_per_second
            && self.media_devices <= ceiling.media_devices
    }

    fn encode(self) -> String {
        format!("{},{},{},{},{},{}", self.slots, self.cpu_cores, self.memory_bytes, self.scratch_bytes, self.network_bits_per_second, self.media_devices)
    }

    fn decode(value: &str) -> Result<Self, RunnerError> {
        let fields: Vec<_> = value.split(',').collect();
        if fields.len() != 6 {
            return Err(RunnerError::Malformed("resource record field count".into()));
        }
        Ok(Self {
            slots: parse(fields[0], "slots")?, cpu_cores: parse(fields[1], "cpu cores")?,
            memory_bytes: parse(fields[2], "memory bytes")?, scratch_bytes: parse(fields[3], "scratch bytes")?,
            network_bits_per_second: parse(fields[4], "network bits")?, media_devices: parse(fields[5], "media devices")?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourcePool {
    ceiling: Resources,
    allocated: Resources,
}

impl ResourcePool {
    pub fn new(ceiling: Resources) -> Result<Self, RunnerError> {
        if ceiling.slots == 0 || ceiling.cpu_cores == 0 || ceiling.memory_bytes == 0 {
            return Err(RunnerError::InvalidPlan("resource ceiling requires slots, CPU, and memory".into()));
        }
        Ok(Self { ceiling, allocated: Resources::default() })
    }

    fn reserve(&mut self, requested: Resources) -> Result<(), RunnerError> {
        let next = self.allocated.checked_add(requested).ok_or(RunnerError::ResourceCeiling)?;
        if !next.fits_within(self.ceiling) {
            return Err(RunnerError::ResourceCeiling);
        }
        self.allocated = next;
        Ok(())
    }

    fn release(&mut self, resources: Resources) -> Result<(), RunnerError> {
        self.allocated = self.allocated.checked_sub(resources)
            .ok_or_else(|| RunnerError::JournalInvariant("resource release exceeds allocation".into()))?;
        Ok(())
    }

    pub fn allocated(&self) -> Resources { self.allocated }
    pub fn ceiling(&self) -> Resources { self.ceiling }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RunState {
    Pending,
    Running { started_ms: u64, deadline_ms: u64, resources: Resources },
    Completed { result_digest: Digest, equivalent: bool, correct: bool, metrics: BTreeSet<String> },
    Failed { reason: String },
    TimedOut { deadline_ms: u64 },
}

impl RunState {
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Completed { .. } | Self::Failed { .. } | Self::TimedOut { .. })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DurabilityProfile {
    pub acknowledgement_point: String,
    pub flush_primitive: String,
    pub stable_media_required: bool,
    pub protection_profile: String,
    pub tolerated_storage_failures: u32,
    pub degraded_write_policy: String,
    pub client_write_cache: String,
    pub server_write_cache: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EquivalenceDisposition {
    RankedEquivalent,
    DiagnosticNonEquivalent,
}

pub fn durability_equivalence(
    frozen: &DurabilityProfile,
    observed: &DurabilityProfile,
) -> EquivalenceDisposition {
    if frozen == observed {
        EquivalenceDisposition::RankedEquivalent
    } else {
        EquivalenceDisposition::DiagnosticNonEquivalent
    }
}

/// Fairness requires the complete preregistered environment, without missing,
/// changed, empty, or post-hoc fields.
pub fn verify_fair_environment(
    frozen: &BTreeMap<String, String>,
    observed: &BTreeMap<String, String>,
    required_fields: &BTreeSet<String>,
) -> Result<(), RunnerError> {
    if frozen.keys().cloned().collect::<BTreeSet<_>>() != *required_fields
        || frozen.values().any(String::is_empty)
        || frozen != observed
    {
        return Err(RunnerError::FairnessMismatch);
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Transition {
    Configure { ceiling: Resources, timeout_ms: u64 },
    Enqueue { run: Digest },
    Start { run: Digest, started_ms: u64, deadline_ms: u64, resources: Resources },
    Complete { run: Digest, result_digest: Digest, equivalent: bool, correct: bool, metrics: BTreeSet<String> },
    Fail { run: Digest, reason: String },
    Timeout { run: Digest, deadline_ms: u64 },
}

impl Transition {
    fn write_encoded(&self, out: &mut String) {
        use fmt::Write as _;
        match self {
            Self::Configure { ceiling, timeout_ms } => {
                write!(out, "configure|{}|{timeout_ms}", ceiling.encode()).expect("string write");
            }
            Self::Enqueue { run } => {
                out.push_str("enqueue|");
                run.write_hex(out);
            }
            Self::Start { run, started_ms, deadline_ms, resources } => {
                out.push_str("start|");
                run.write_hex(out);
                write!(out, "|{started_ms}|{deadline_ms}|{}", resources.encode()).expect("string write");
            }
            Self::Complete { run, result_digest, equivalent, correct, metrics } => {
                out.push_str("complete|");
                run.write_hex(out);
                out.push('|');
                result_digest.write_hex(out);
                write!(out, "|{}|{}|", bit(*equivalent), bit(*correct)).expect("string write");
                for (i, m) in metrics.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(m);
                }
            }
            Self::Fail { run, reason } => {
                out.push_str("fail|");
                run.write_hex(out);
                out.push('|');
                out.push_str(&hex_encode(reason.as_bytes()));
            }
            Self::Timeout { run, deadline_ms } => {
                out.push_str("timeout|");
                run.write_hex(out);
                write!(out, "|{deadline_ms}").expect("string write");
            }
        }
    }

    fn decode(value: &str) -> Result<Self, RunnerError> {
        let fields: Vec<_> = value.split('|').collect();
        match fields.as_slice() {
            ["configure", ceiling, timeout_ms] => Ok(Self::Configure {
                ceiling: Resources::decode(ceiling)?, timeout_ms: parse(timeout_ms, "timeout")?,
            }),
            ["enqueue", run] => Ok(Self::Enqueue { run: Digest::from_hex(run)? }),
            ["start", run, started, deadline, resources] => Ok(Self::Start {
                run: Digest::from_hex(run)?, started_ms: parse(started, "start time")?,
                deadline_ms: parse(deadline, "deadline")?, resources: Resources::decode(resources)?,
            }),
            ["complete", run, result, equivalent, correct, metrics] => Ok(Self::Complete {
                run: Digest::from_hex(run)?, result_digest: Digest::from_hex(result)?,
                equivalent: parse_bit(equivalent)?, correct: parse_bit(correct)?,
                metrics: if metrics.is_empty() { BTreeSet::new() } else { metrics.split(',').map(str::to_string).collect() },
            }),
            ["fail", run, reason] => Ok(Self::Fail { run: Digest::from_hex(run)?, reason: String::from_utf8(hex_decode(reason)?).map_err(|_| RunnerError::Malformed("failure reason is not UTF-8".into()))? }),
            ["timeout", run, deadline] => Ok(Self::Timeout { run: Digest::from_hex(run)?, deadline_ms: parse(deadline, "deadline")? }),
            _ => Err(RunnerError::Malformed("unknown transition or field count".into())),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct JournalEntry {
    sequence: u64,
    previous: Digest,
    transition: Transition,
    digest: Digest,
}

impl JournalEntry {
    fn append_encoded(
        sequence: u64,
        previous: Digest,
        transition: &Transition,
        out: &mut String,
    ) -> Digest {
        use fmt::Write as _;
        let line_start = out.len();
        write!(out, "{JOURNAL_VERSION}|{sequence}|").expect("string write");
        previous.write_hex(out);
        out.push('|');
        transition.write_encoded(out);
        let digest = sha256(&out.as_bytes()[line_start..]);
        out.push('|');
        digest.write_hex(out);
        out.push('\n');
        digest
    }

    fn decode(line: &str) -> Result<Self, RunnerError> {
        let mut fields = line.rsplitn(2, '|');
        let digest = fields.next().ok_or_else(|| RunnerError::Malformed("missing journal digest".into()))?;
        let payload = fields.next().ok_or_else(|| RunnerError::Malformed("missing journal payload".into()))?;
        let digest = Digest::from_hex(digest)?;
        if sha256(payload.as_bytes()) != digest {
            return Err(RunnerError::JournalDigest);
        }
        let mut header = payload.splitn(4, '|');
        if parse::<u8>(header.next().unwrap_or(""), "journal version")? != JOURNAL_VERSION {
            return Err(RunnerError::Malformed("unsupported journal version".into()));
        }
        let sequence = parse(header.next().unwrap_or(""), "journal sequence")?;
        let previous = Digest::from_hex(header.next().unwrap_or(""))?;
        let transition = Transition::decode(header.next().unwrap_or(""))?;
        Ok(Self { sequence, previous, transition, digest })
    }
}

pub struct Runner {
    path: PathBuf,
    file: File,
    states: BTreeMap<Digest, RunState>,
    pool: ResourcePool,
    timeout_ms: u64,
    next_sequence: u64,
    journal_head: Digest,
    fsync_count: u64,
}

impl Runner {
    pub fn create(path: impl AsRef<Path>, run_ids: impl IntoIterator<Item = Digest>, ceiling: Resources, timeout_ms: u64) -> Result<Self, RunnerError> {
        if timeout_ms == 0 { return Err(RunnerError::InvalidPlan("timeout must be nonzero".into())); }
        let path = path.as_ref().to_path_buf();
        if path.exists() { return Err(RunnerError::JournalExists); }
        let pool = ResourcePool::new(ceiling)?;
        let mut ids: Vec<_> = run_ids.into_iter().collect();
        ids.sort();
        if ids.is_empty() { return Err(RunnerError::InvalidPlan("runner requires at least one run".into())); }
        if ids.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(RunnerError::InvalidPlan("runner identities must be unique".into()));
        }
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let mut batch = String::with_capacity((ids.len() + 1) * 168);
        let mut next_sequence = 0u64;
        let mut journal_head = GENESIS_DIGEST;
        let cfg_tx = Transition::Configure { ceiling, timeout_ms };
        journal_head = JournalEntry::append_encoded(next_sequence, journal_head, &cfg_tx, &mut batch);
        next_sequence += 1;

        let mut states = BTreeMap::new();
        for run in ids {
            states.insert(run, RunState::Pending);
            let enq_tx = Transition::Enqueue { run };
            journal_head = JournalEntry::append_encoded(next_sequence, journal_head, &enq_tx, &mut batch);
            next_sequence += 1;
        }

        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .append(true)
            .open(&path)
            .map_err(|err| {
                if err.kind() == io::ErrorKind::AlreadyExists {
                    RunnerError::JournalExists
                } else {
                    RunnerError::Io(err)
                }
            })?;
        file.write_all(batch.as_bytes())?;
        file.sync_all()?;
        let mut fsync_count = 1u64;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if let Ok(dir) = File::open(parent) {
                if dir.sync_all().is_ok() {
                    fsync_count += 1;
                }
            }
        }
        let _ = &path;
        Ok(Self {
            path,
            file,
            states,
            pool,
            timeout_ms,
            next_sequence,
            journal_head,
            fsync_count,
        })
    }

    pub fn resume(path: impl AsRef<Path>, now_ms: u64) -> Result<Self, RunnerError> {
        let path = path.as_ref().to_path_buf();
        let reader_file = File::open(&path)?;
        let mut entries = Vec::new();
        let mut next_sequence = 0;
        let mut journal_head = GENESIS_DIGEST;
        for line in BufReader::new(reader_file).lines() {
            let line = line?;
            if line.is_empty() { return Err(RunnerError::Malformed("blank journal line".into())); }
            let entry = JournalEntry::decode(&line)?;
            if entry.sequence != next_sequence || entry.previous != journal_head {
                return Err(RunnerError::JournalChain);
            }
            next_sequence += 1;
            journal_head = entry.digest;
            entries.push(entry);
        }
        let (ceiling, timeout_ms) = match entries.first().map(|entry| &entry.transition) {
            Some(Transition::Configure { ceiling, timeout_ms }) if *timeout_ms > 0 => (*ceiling, *timeout_ms),
            _ => return Err(RunnerError::Malformed("journal must begin with a valid frozen configuration".into())),
        };
        let append_file = OpenOptions::new().append(true).open(&path)?;
        let mut runner = Self {
            path,
            file: append_file,
            states: BTreeMap::new(),
            pool: ResourcePool::new(ceiling)?,
            timeout_ms,
            next_sequence: 0,
            journal_head: GENESIS_DIGEST,
            fsync_count: 0,
        };
        for entry in entries {
            runner.apply(&entry.transition)?;
            runner.next_sequence += 1;
            runner.journal_head = entry.digest;
        }
        if runner.states.is_empty() { return Err(RunnerError::Malformed("journal contains no runs".into())); }
        runner.expire(now_ms)?;
        Ok(runner)
    }

    pub fn start(&mut self, run: Digest, now_ms: u64, resources: Resources) -> Result<(), RunnerError> {
        let deadline_ms = now_ms.checked_add(self.timeout_ms).ok_or(RunnerError::ClockOverflow)?;
        self.record(Transition::Start { run, started_ms: now_ms, deadline_ms, resources })
    }

    pub fn complete(&mut self, run: Digest, result_digest: Digest, equivalent: bool, correct: bool, metrics: BTreeSet<String>) -> Result<(), RunnerError> {
        self.record(Transition::Complete { run, result_digest, equivalent, correct, metrics })
    }

    pub fn fail(&mut self, run: Digest, reason: impl Into<String>) -> Result<(), RunnerError> {
        let reason = reason.into();
        if reason.is_empty() { return Err(RunnerError::Malformed("failure reason cannot be empty".into())); }
        self.record(Transition::Fail { run, reason })
    }

    pub fn expire(&mut self, now_ms: u64) -> Result<Vec<Digest>, RunnerError> {
        let expired: Vec<_> = self.states.iter().filter_map(|(run, state)| match state {
            RunState::Running { deadline_ms, .. } if now_ms >= *deadline_ms => Some((*run, *deadline_ms)),
            _ => None,
        }).collect();
        if !expired.is_empty() {
            let transitions: Vec<_> = expired
                .iter()
                .map(|(run, deadline_ms)| Transition::Timeout { run: *run, deadline_ms: *deadline_ms })
                .collect();
            self.record_batch(&transitions)?;
        }
        Ok(expired.into_iter().map(|(run, _)| run).collect())
    }

    pub fn path(&self) -> &Path { &self.path }
    pub fn state(&self, run: Digest) -> Option<&RunState> { self.states.get(&run) }
    pub fn states(&self) -> &BTreeMap<Digest, RunState> { &self.states }
    pub fn allocated_resources(&self) -> Resources { self.pool.allocated() }
    pub fn journal_head(&self) -> Digest { self.journal_head }
    pub fn fsync_count(&self) -> u64 { self.fsync_count }

    fn record(&mut self, transition: Transition) -> Result<(), RunnerError> {
        self.record_batch(std::slice::from_ref(&transition))
    }

    fn record_batch(&mut self, transitions: &[Transition]) -> Result<(), RunnerError> {
        if transitions.is_empty() {
            return Ok(());
        }
        let mut overlay: BTreeMap<Digest, RunState> = BTreeMap::new();
        let mut staged_pool = self.pool.clone();
        let mut seq = self.next_sequence;
        let mut head = self.journal_head;
        let mut encoded = String::with_capacity(transitions.len() * 192);
        for transition in transitions {
            match transition {
                Transition::Configure { .. } if seq != 0 => {
                    return Err(RunnerError::JournalInvariant("configuration may appear only at genesis".into()));
                }
                Transition::Configure { .. } => {}
                _ if seq == 0 => {
                    return Err(RunnerError::JournalInvariant("journal configuration is missing".into()));
                }
                _ => {}
            }
            stage_transition(&self.states, &mut overlay, &mut staged_pool, self.timeout_ms, transition)?;
            head = JournalEntry::append_encoded(seq, head, transition, &mut encoded);
            seq += 1;
        }
        self.file.write_all(encoded.as_bytes())?;
        self.file.sync_all()?;
        self.fsync_count += 1;
        for (run, next_state) in overlay {
            self.states.insert(run, next_state);
        }
        self.pool = staged_pool;
        self.next_sequence = seq;
        self.journal_head = head;
        Ok(())
    }

    fn apply(&mut self, transition: &Transition) -> Result<(), RunnerError> {
        match transition {
            Transition::Configure { .. } if self.next_sequence != 0 => return Err(RunnerError::JournalInvariant("configuration may appear only at genesis".into())),
            Transition::Configure { .. } => {}
            _ if self.next_sequence == 0 => return Err(RunnerError::JournalInvariant("journal configuration is missing".into())),
            _ => {}
        }
        apply_transition(&mut self.states, &mut self.pool, self.timeout_ms, transition)
    }
}

fn lookup_run_state<'a>(
    base: &'a BTreeMap<Digest, RunState>,
    overlay: &'a BTreeMap<Digest, RunState>,
    run: &Digest,
) -> Option<&'a RunState> {
    overlay.get(run).or_else(|| base.get(run))
}

fn stage_transition(
    base: &BTreeMap<Digest, RunState>,
    overlay: &mut BTreeMap<Digest, RunState>,
    pool: &mut ResourcePool,
    timeout_ms: u64,
    transition: &Transition,
) -> Result<(), RunnerError> {
    match transition {
        Transition::Configure { ceiling, timeout_ms: frozen_timeout } => {
            if !base.is_empty() || !overlay.is_empty() || pool.allocated() != Resources::default()
                || pool.ceiling() != *ceiling || timeout_ms != *frozen_timeout
            {
                return Err(RunnerError::JournalInvariant("frozen runner configuration changed".into()));
            }
        }
        Transition::Enqueue { run } => {
            if lookup_run_state(base, overlay, run).is_some() {
                return Err(RunnerError::InvalidTransition("duplicate enqueue".into()));
            }
            overlay.insert(*run, RunState::Pending);
        }
        Transition::Start { run, started_ms, deadline_ms, resources } => {
            if *deadline_ms <= *started_ms {
                return Err(RunnerError::InvalidTransition("deadline must follow start".into()));
            }
            match lookup_run_state(base, overlay, run) {
                Some(RunState::Pending) => {}
                _ => return Err(RunnerError::InvalidTransition("only a pending run may start".into())),
            }
            pool.reserve(*resources)?;
            overlay.insert(*run, RunState::Running { started_ms: *started_ms, deadline_ms: *deadline_ms, resources: *resources });
        }
        Transition::Complete { run, result_digest, equivalent, correct, metrics } => {
            let resources = match lookup_run_state(base, overlay, run) {
                Some(RunState::Running { resources, .. }) => *resources,
                _ => return Err(RunnerError::InvalidTransition("only a running run may become terminal".into())),
            };
            pool.release(resources)?;
            overlay.insert(*run, RunState::Completed {
                result_digest: *result_digest,
                equivalent: *equivalent,
                correct: *correct,
                metrics: metrics.clone(),
            });
        }
        Transition::Fail { run, reason } => {
            let resources = match lookup_run_state(base, overlay, run) {
                Some(RunState::Running { resources, .. }) => *resources,
                _ => return Err(RunnerError::InvalidTransition("only a running run may become terminal".into())),
            };
            pool.release(resources)?;
            overlay.insert(*run, RunState::Failed { reason: reason.clone() });
        }
        Transition::Timeout { run, deadline_ms } => {
            let (resources, recorded_deadline) = match lookup_run_state(base, overlay, run) {
                Some(RunState::Running { resources, deadline_ms, .. }) => (*resources, *deadline_ms),
                _ => return Err(RunnerError::InvalidTransition("only a running run may time out".into())),
            };
            if recorded_deadline != *deadline_ms {
                return Err(RunnerError::JournalInvariant("timeout deadline changed".into()));
            }
            pool.release(resources)?;
            overlay.insert(*run, RunState::TimedOut { deadline_ms: *deadline_ms });
        }
    }
    Ok(())
}

fn apply_transition(states: &mut BTreeMap<Digest, RunState>, pool: &mut ResourcePool, timeout_ms: u64, transition: &Transition) -> Result<(), RunnerError> {
    match transition {
        Transition::Configure { ceiling, timeout_ms: frozen_timeout } => {
            if !states.is_empty() || pool.allocated() != Resources::default() || pool.ceiling() != *ceiling || timeout_ms != *frozen_timeout {
                return Err(RunnerError::JournalInvariant("frozen runner configuration changed".into()));
            }
        }
        Transition::Enqueue { run } => {
            if states.insert(*run, RunState::Pending).is_some() { return Err(RunnerError::InvalidTransition("duplicate enqueue".into())); }
        }
        Transition::Start { run, started_ms, deadline_ms, resources } => {
            if *deadline_ms <= *started_ms { return Err(RunnerError::InvalidTransition("deadline must follow start".into())); }
            match states.get(run) { Some(RunState::Pending) => {}, _ => return Err(RunnerError::InvalidTransition("only a pending run may start".into())) }
            pool.reserve(*resources)?;
            states.insert(*run, RunState::Running { started_ms: *started_ms, deadline_ms: *deadline_ms, resources: *resources });
        }
        Transition::Complete { run, result_digest, equivalent, correct, metrics } => {
            let resources = running_resources(states, *run)?;
            pool.release(resources)?;
            states.insert(*run, RunState::Completed { result_digest: *result_digest, equivalent: *equivalent, correct: *correct, metrics: metrics.clone() });
        }
        Transition::Fail { run, reason } => {
            let resources = running_resources(states, *run)?;
            pool.release(resources)?;
            states.insert(*run, RunState::Failed { reason: reason.clone() });
        }
        Transition::Timeout { run, deadline_ms } => {
            let (resources, recorded_deadline) = match states.get(run) {
                Some(RunState::Running { resources, deadline_ms, .. }) => (*resources, *deadline_ms),
                _ => return Err(RunnerError::InvalidTransition("only a running run may time out".into())),
            };
            if recorded_deadline != *deadline_ms { return Err(RunnerError::JournalInvariant("timeout deadline changed".into())); }
            pool.release(resources)?;
            states.insert(*run, RunState::TimedOut { deadline_ms: *deadline_ms });
        }
    }
    Ok(())
}

fn running_resources(states: &BTreeMap<Digest, RunState>, run: Digest) -> Result<Resources, RunnerError> {
    match states.get(&run) {
        Some(RunState::Running { resources, .. }) => Ok(*resources),
        _ => Err(RunnerError::InvalidTransition("only a running run may become terminal".into())),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompletionAudit {
    pub complete: bool,
    pub issues: Vec<AuditIssue>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AuditIssue {
    MissingRun(Digest),
    UnexpectedRun(Digest),
    NonTerminal(Digest),
    Failed(Digest),
    TimedOut(Digest),
    NonEquivalent(Digest),
    Incorrect(Digest),
    MissingMetric { run: Digest, metric: String },
    MissingSystem(String),
}

pub fn audit_completion(
    required_runs: impl IntoIterator<Item = Digest>,
    states: &BTreeMap<Digest, RunState>,
    required_metrics: &BTreeSet<String>,
    required_systems: &BTreeSet<String>,
    observed_systems: &BTreeSet<String>,
) -> CompletionAudit {
    let required: BTreeSet<_> = required_runs.into_iter().collect();
    let mut issues = Vec::new();
    for run in &required {
        match states.get(run) {
            None => issues.push(AuditIssue::MissingRun(*run)),
            Some(RunState::Pending | RunState::Running { .. }) => issues.push(AuditIssue::NonTerminal(*run)),
            Some(RunState::Failed { .. }) => issues.push(AuditIssue::Failed(*run)),
            Some(RunState::TimedOut { .. }) => issues.push(AuditIssue::TimedOut(*run)),
            Some(RunState::Completed { equivalent, correct, metrics, .. }) => {
                if !equivalent { issues.push(AuditIssue::NonEquivalent(*run)); }
                if !correct { issues.push(AuditIssue::Incorrect(*run)); }
                for metric in required_metrics.difference(metrics) {
                    issues.push(AuditIssue::MissingMetric { run: *run, metric: metric.clone() });
                }
            }
        }
    }
    for run in states.keys().filter(|run| !required.contains(run)) { issues.push(AuditIssue::UnexpectedRun(*run)); }
    for system in required_systems.difference(observed_systems) { issues.push(AuditIssue::MissingSystem(system.clone())); }
    issues.sort();
    CompletionAudit { complete: issues.is_empty(), issues }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompetitiveConclusion { HarnessFsSuperior, HarnessFsRegression, Tie, Inconclusive }

pub fn classify_confidence_interval(lower: f64, upper: f64, practical_margin: f64) -> Result<CompetitiveConclusion, RunnerError> {
    if !lower.is_finite() || !upper.is_finite() || !practical_margin.is_finite() || practical_margin <= 0.0 || lower > upper {
        return Err(RunnerError::Malformed("invalid confidence interval or practical margin".into()));
    }
    Ok(if lower > practical_margin {
        CompetitiveConclusion::HarnessFsSuperior
    } else if upper < -practical_margin {
        CompetitiveConclusion::HarnessFsRegression
    } else if lower >= -practical_margin && upper <= practical_margin {
        CompetitiveConclusion::Tie
    } else {
        CompetitiveConclusion::Inconclusive
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetricDirection {
    HigherIsBetter,
    LowerIsBetter,
}

/// Deterministic paired percentile bootstrap used by the competitive oracle.
pub fn paired_bootstrap_confidence_interval(
    harnessfs: &[f64],
    competitor: &[f64],
    direction: MetricDirection,
    resamples: usize,
    seed: u64,
) -> Result<(f64, f64), RunnerError> {
    if harnessfs.is_empty() || harnessfs.len() != competitor.len() || resamples < 10_000 {
        return Err(RunnerError::Malformed("paired bootstrap requires equal nonempty samples and at least 10000 resamples".into()));
    }
    if harnessfs.iter().chain(competitor).any(|sample| !sample.is_finite() || *sample <= 0.0) {
        return Err(RunnerError::Malformed("competitive samples must be finite and strictly positive".into()));
    }
    let mut generator = SplitMix64(seed);
    let mut effects = Vec::with_capacity(resamples);
    for _ in 0..resamples {
        let mut harness_sum = 0.0;
        let mut competitor_sum = 0.0;
        for _ in 0..harnessfs.len() {
            let index = unbiased_index(&mut generator, harnessfs.len());
            harness_sum += harnessfs[index];
            competitor_sum += competitor[index];
        }
        let effect = match direction {
            MetricDirection::HigherIsBetter => harness_sum / competitor_sum - 1.0,
            MetricDirection::LowerIsBetter => competitor_sum / harness_sum - 1.0,
        };
        effects.push(effect);
    }
    effects.sort_by(f64::total_cmp);
    let lower_index = (resamples as f64 * 0.025).floor() as usize;
    let upper_index = (resamples as f64 * 0.975).ceil() as usize - 1;
    Ok((effects[lower_index], effects[upper_index]))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreregistrationSeal {
    pub manifest_digest: Digest,
    pub sealed_at: String,
    pub scored_results_not_before: String,
}

impl PreregistrationSeal {
    pub fn validate(&self) -> Result<(), RunnerError> {
        let sealed = parse_canonical_utc(&self.sealed_at)?;
        let not_before = parse_canonical_utc(&self.scored_results_not_before)?;
        if sealed >= not_before {
            return Err(RunnerError::SealOrder);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScoredSampleEnvelope {
    pub manifest_digest: Digest,
    pub case_id: Digest,
    pub run_id: Digest,
    pub observed_at: String,
}

/// Enforce digest and timestamp order before a scored result can enter state.
pub fn validate_scored_sample(
    seal: &PreregistrationSeal,
    expected_case: Digest,
    expected_run: Digest,
    sample: &ScoredSampleEnvelope,
) -> Result<(), RunnerError> {
    seal.validate()?;
    if sample.manifest_digest != seal.manifest_digest {
        return Err(RunnerError::ManifestDigest);
    }
    if sample.case_id != expected_case || sample.run_id != expected_run {
        return Err(RunnerError::SampleIdentity);
    }
    let observed = parse_canonical_utc(&sample.observed_at)?;
    let not_before = parse_canonical_utc(&seal.scored_results_not_before)?;
    if observed < not_before {
        return Err(RunnerError::ScoredBeforeSeal);
    }
    Ok(())
}

fn parse_canonical_utc(value: &str) -> Result<i64, RunnerError> {
    let bytes = value.as_bytes();
    if bytes.len() != 20
        || bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'T'
        || bytes[13] != b':' || bytes[16] != b':' || bytes[19] != b'Z'
        || bytes.iter().enumerate().any(|(index, byte)| {
            !matches!(index, 4 | 7 | 10 | 13 | 16 | 19) && !byte.is_ascii_digit()
        })
    {
        return Err(RunnerError::Malformed("timestamp must use canonical YYYY-MM-DDTHH:MM:SSZ UTC".into()));
    }
    let number = |begin: usize, end: usize| -> Result<i64, RunnerError> {
        std::str::from_utf8(&bytes[begin..end])
            .map_err(|_| RunnerError::Malformed("timestamp is not UTF-8".into()))?
            .parse()
            .map_err(|_| RunnerError::Malformed("timestamp contains an invalid number".into()))
    };
    let year=number(0,4)?; let month=number(5,7)?; let day=number(8,10)?;
    let hour=number(11,13)?; let minute=number(14,16)?; let second=number(17,19)?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = [31,if leap {29}else{28},31,30,31,30,31,31,30,31,30,31];
    if !(1..=12).contains(&month) || day < 1 || day > month_days[month as usize - 1]
        || hour > 23 || minute > 59 || second > 59
    {
        return Err(RunnerError::Malformed("timestamp fields are outside the UTC calendar".into()));
    }
    let adjusted_year = year - i64::from(month <= 2);
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year - era * 400;
    let shifted_month = month + if month > 2 {-3} else {9};
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146097 + day_of_era - 719468;
    Ok(days * 86400 + hour * 3600 + minute * 60 + second)
}

#[derive(Debug)]
pub enum RunnerError {
    Io(io::Error), InvalidPlan(String), Malformed(String), InvalidTransition(String), JournalInvariant(String),
    JournalExists, JournalDigest, JournalChain, ResourceCeiling, ClockOverflow,
    SealOrder, ManifestDigest, SampleIdentity, ScoredBeforeSeal, FairnessMismatch,
}

impl fmt::Display for RunnerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result { write!(formatter, "{self:?}") }
}
impl std::error::Error for RunnerError {}
impl From<io::Error> for RunnerError { fn from(value: io::Error) -> Self { Self::Io(value) } }

fn parse<T: std::str::FromStr>(value: &str, label: &str) -> Result<T, RunnerError> {
    value.parse().map_err(|_| RunnerError::Malformed(format!("invalid {label}")))
}
fn bit(value: bool) -> u8 { u8::from(value) }
fn parse_bit(value: &str) -> Result<bool, RunnerError> { match value { "0" => Ok(false), "1" => Ok(true), _ => Err(RunnerError::Malformed("invalid Boolean bit".into())) } }
fn hex_encode(value: &[u8]) -> String { value.iter().map(|byte| format!("{byte:02x}")).collect() }
fn hex_decode(value: &str) -> Result<Vec<u8>, RunnerError> {
    if value.len() % 2 != 0 { return Err(RunnerError::Malformed("odd hexadecimal length".into())); }
    (0..value.len()).step_by(2).map(|index| u8::from_str_radix(&value[index..index + 2], 16).map_err(|_| RunnerError::Malformed("invalid hexadecimal byte".into()))).collect()
}

fn digest_fields<'a>(domain: &[u8], fields: impl IntoIterator<Item = &'a [u8]>) -> Digest {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&(domain.len() as u64).to_be_bytes());
    bytes.extend_from_slice(domain);
    for field in fields {
        bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
        bytes.extend_from_slice(field);
    }
    sha256(&bytes)
}

fn sha256_compress(state: &mut [u32; 8], chunk: &[u8]) {
    const K: [u32; 64] = [
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
    ];
    let mut words = [0u32; 64];
    for (index, word) in words[..16].iter_mut().enumerate() {
        *word = u32::from_be_bytes(chunk[index * 4..index * 4 + 4].try_into().expect("four bytes"));
    }
    for index in 16..64 {
        let s0 = words[index - 15].rotate_right(7) ^ words[index - 15].rotate_right(18) ^ (words[index - 15] >> 3);
        let s1 = words[index - 2].rotate_right(17) ^ words[index - 2].rotate_right(19) ^ (words[index - 2] >> 10);
        words[index] = words[index - 16].wrapping_add(s0).wrapping_add(words[index - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for index in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let choice = (e & f) ^ (!e & g);
        let temp1 = h.wrapping_add(s1).wrapping_add(choice).wrapping_add(K[index]).wrapping_add(words[index]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(majority);
        h = g; g = f; f = e; e = d.wrapping_add(temp1); d = c; c = b; b = a; a = temp1.wrapping_add(temp2);
    }
    for (slot, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *slot = slot.wrapping_add(value);
    }
}

fn sha256(input: &[u8]) -> Digest {
    const INITIAL: [u32; 8] = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    let mut state = INITIAL;
    let mut chunks = input.chunks_exact(64);
    for chunk in &mut chunks {
        sha256_compress(&mut state, chunk);
    }
    let rem = chunks.remainder();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total_tail = if rem.len() < 56 { 64 } else { 128 };
    tail[total_tail - 8..total_tail].copy_from_slice(&bit_len.to_be_bytes());
    for chunk in tail[..total_tail].chunks_exact(64) {
        sha256_compress(&mut state, chunk);
    }
    let mut output = [0u8; 32];
    for (index, value) in state.iter().enumerate() {
        output[index * 4..index * 4 + 4].copy_from_slice(&value.to_be_bytes());
    }
    Digest(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_journal(label: &str) -> PathBuf {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        std::env::temp_dir().join(format!("hfs-benchmark-{label}-{}-{nonce}.journal", std::process::id()))
    }
    fn ceiling() -> Resources { Resources { slots:1,cpu_cores:4,memory_bytes:1024,scratch_bytes:2048,network_bits_per_second:1000,media_devices:1 } }
    fn lease() -> Resources { Resources { slots:1,cpu_cores:2,memory_bytes:512,scratch_bytes:1024,network_bits_per_second:500,media_devices:1 } }
    fn run(value: &str) -> Digest { sha256(value.as_bytes()) }
    fn fault_identities(topologies: &[(String,u32)]) -> BTreeMap<String,Vec<String>> {
        topologies.iter().map(|(topology,count)|(topology.clone(),(0..*count).map(|index|format!("{topology}-storage-{index}")).collect())).collect()
    }

    #[test]
    fn sha256_and_identity_are_stable_and_unambiguous() {
        assert_eq!(sha256(b"abc").to_hex(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let base = Cell { protocol_id:"p".into(),topology:"community-2-storage".into(),storage_count:2,system:"hfs".into(),workload:"ab".into(),cache_state:"c".into(),condition:"healthy".into(),protection_profile:"2+2".into(),durability_profile:"stable".into(),workload_class:WorkloadClass::Real };
        let mut other=base.clone(); other.workload="a".into(); other.cache_state="bc".into();
        assert_ne!(base.id(), other.id()); assert_eq!(base.id(), base.clone().id());
        let mut other_topology=base.clone(); other_topology.topology="community-3-storage".into(); other_topology.storage_count=3;
        assert_ne!(base.id(),other_topology.id());
    }

    #[test]
    fn plan_order_is_reproducible_and_input_order_independent() {
        let topologies=[("community-2-storage".into(),2),("community-3-storage".into(),3)];
        let mut cells=expand_cells("p", &topologies, &["b".into(),"a".into()], &[("real".into(),WorkloadClass::Real),("micro".into(),WorkloadClass::Micro)], &["warm".into(),"cold".into()], &["healthy".into()], "layout", "stable").unwrap();
        let rules=PlanRules { micro_blocks:7,real_repetitions:10,fault_repetitions:5,fault_identities_by_topology:fault_identities(&topologies),seed:42 };
        let first=build_plan(cells.clone(),&rules).unwrap(); cells.reverse(); let second=build_plan(cells,&rules).unwrap();
        assert_eq!(first,second); assert_eq!(first.cells.len(),16); assert_eq!(first.runs.len(),136); assert_ne!(first.schedule,first.runs.iter().map(RunSpec::id).collect::<Vec<_>>());
    }

    #[test]
    fn community_master_expands_every_frozen_cell_and_repetition() {
        let systems=["harnessfs-community","local-nvme","nfsv4.2","beegfs","cephfs"].map(str::to_string);
        let topologies=[("community-2-storage".into(),2),("community-3-storage".into(),3),("community-4-storage".into(),4)];
        let names=["git-clone","git-fetch","git-status","git-checkout","checkout-build-loop","archive-extract","tree-walk","artifact-publication","sequential-read","sequential-write","random-4k-read","random-4k-write","metadata-lookup","metadata-getattr","metadata-create-unlink","metadata-rename"];
        let workloads:Vec<_>=names.into_iter().enumerate().map(|(index,name)|(name.to_string(),if index<12 {WorkloadClass::Real}else{WorkloadClass::Micro})).collect();
        let cells=expand_cells("hfs-community-competitive-2026q3",&topologies,&systems,&workloads,&["cold".into(),"warm".into()],&["healthy".into(),"one-storage-failure".into(),"repair".into(),"scrub".into()],"declared-layout-all-members","stable-all-required-members-v1").unwrap();
        let rules=PlanRules { micro_blocks:7,real_repetitions:10,fault_repetitions:5,fault_identities_by_topology:fault_identities(&topologies),seed:75239429 };
        let plan=build_plan(cells,&rules).unwrap();
        assert_eq!(plan.cells.len(),1_920); assert_eq!(plan.runs.len(),26_040); assert_eq!(plan.schedule.len(),26_040);
        assert_eq!(plan.schedule.iter().copied().collect::<BTreeSet<_>>().len(),26_040);
    }

    #[test]
    fn fault_cells_require_every_identity_and_repetition() {
        let topologies=[("community-2-storage".into(),2),("community-3-storage".into(),3)];
        let cells=expand_cells("p", &topologies, &["hfs".into()], &[("git".into(),WorkloadClass::Real)], &["cold".into()], &["repair".into()], "layout", "stable").unwrap();
        let rules=PlanRules { micro_blocks:7,real_repetitions:10,fault_repetitions:5,fault_identities_by_topology:fault_identities(&topologies),seed:1 };
        let plan=build_plan(cells,&rules).unwrap(); assert_eq!(plan.runs.len(),25);
        let topology_by_cell:BTreeMap<_,_>=plan.cells.iter().map(|cell|(cell.id(),cell.topology.as_str())).collect();
        assert_eq!(plan.runs.iter().filter_map(|run|run.fault_identity.as_ref().map(|identity|(topology_by_cell[&run.cell_id],identity))).collect::<BTreeSet<_>>().len(),5);
    }

    #[test]
    fn resume_preserves_state_and_resources() {
        let path=temp_journal("resume"); let first=run("first"); let second=run("second");
        let mut runner=Runner::create(&path,[first,second],ceiling(),100).unwrap(); runner.start(first,10,lease()).unwrap();
        let head=runner.journal_head(); drop(runner);
        let resumed=Runner::resume(&path,50).unwrap(); assert_eq!(resumed.journal_head(),head); assert!(matches!(resumed.state(first),Some(RunState::Running{started_ms:10,deadline_ms:110,..}))); assert_eq!(resumed.allocated_resources(),lease());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn timeout_is_durable_and_releases_the_lease() {
        let path=temp_journal("timeout"); let id=run("timeout"); let mut runner=Runner::create(&path,[id],ceiling(),100).unwrap(); runner.start(id,20,lease()).unwrap(); drop(runner);
        let resumed=Runner::resume(&path,120).unwrap(); assert!(matches!(resumed.state(id),Some(RunState::TimedOut{deadline_ms:120}))); assert_eq!(resumed.allocated_resources(),Resources::default()); let head=resumed.journal_head(); drop(resumed);
        let resumed_again=Runner::resume(&path,999).unwrap(); assert_eq!(resumed_again.journal_head(),head); fs::remove_file(path).unwrap();
    }

    #[test]
    fn resource_oversubscription_and_invalid_transitions_fail_closed() {
        let path=temp_journal("lease"); let a=run("a"); let b=run("b"); let mut runner=Runner::create(&path,[a,b],ceiling(),100).unwrap(); runner.start(a,0,lease()).unwrap();
        assert!(matches!(runner.start(b,0,lease()),Err(RunnerError::ResourceCeiling))); assert!(matches!(runner.complete(b,run("result"),true,true,BTreeSet::new()),Err(RunnerError::InvalidTransition(_)))); fs::remove_file(path).unwrap();
    }

    #[test]
    fn corrupt_or_reordered_journal_is_rejected() {
        let path=temp_journal("corrupt"); let id=run("a"); drop(Runner::create(&path,[id],ceiling(),100).unwrap());
        let mut bytes=fs::read(&path).unwrap(); let position=bytes.iter().position(|byte|*byte==b'e').unwrap(); bytes[position]=b'E'; fs::write(&path,&bytes).unwrap(); assert!(matches!(Runner::resume(&path,0),Err(RunnerError::JournalDigest))); fs::remove_file(path).unwrap();
    }

    #[test]
    fn incomplete_cells_fail_closed_for_every_reason() {
        let required=[run("a"),run("b"),run("c")]; let mut states=BTreeMap::new(); states.insert(required[0],RunState::Completed { result_digest:run("r"),equivalent:false,correct:false,metrics:BTreeSet::new() }); states.insert(required[1],RunState::TimedOut { deadline_ms:1 });
        let metrics=["latency_p99_ns".to_string()].into_iter().collect(); let required_systems=["harnessfs-community".to_string(),"beegfs".to_string()].into_iter().collect(); let observed=["harnessfs-community".to_string()].into_iter().collect();
        let audit=audit_completion(required,&states,&metrics,&required_systems,&observed); assert!(!audit.complete); assert!(audit.issues.contains(&AuditIssue::MissingRun(required[2]))); assert!(audit.issues.contains(&AuditIssue::TimedOut(required[1]))); assert!(audit.issues.contains(&AuditIssue::NonEquivalent(required[0]))); assert!(audit.issues.contains(&AuditIssue::Incorrect(required[0]))); assert!(audit.issues.contains(&AuditIssue::MissingSystem("beegfs".into())));
    }

    #[test]
    fn fairness_and_durability_require_exact_equivalence() {
        let frozen=DurabilityProfile { acknowledgement_point:"all-stable".into(),flush_primitive:"fsync".into(),stable_media_required:true,protection_profile:"2+2".into(),tolerated_storage_failures:1,degraded_write_policy:"block".into(),client_write_cache:"disabled".into(),server_write_cache:"power-safe".into() };
        assert_eq!(durability_equivalence(&frozen,&frozen),EquivalenceDisposition::RankedEquivalent);
        let mut diagnostic=frozen.clone(); diagnostic.stable_media_required=false;
        assert_eq!(durability_equivalence(&frozen,&diagnostic),EquivalenceDisposition::DiagnosticNonEquivalent);
        let required=["cpu".to_string(),"dataset".to_string()].into_iter().collect();
        let environment=[("cpu".to_string(),"0-3".to_string()),("dataset".to_string(),"sha256:x".to_string())].into_iter().collect();
        assert!(verify_fair_environment(&environment,&environment,&required).is_ok());
        let changed=[("cpu".to_string(),"4-7".to_string()),("dataset".to_string(),"sha256:x".to_string())].into_iter().collect();
        assert!(matches!(verify_fair_environment(&environment,&changed,&required),Err(RunnerError::FairnessMismatch)));
    }

    #[test]
    fn competitive_oracle_uses_strict_frozen_boundaries() {
        use CompetitiveConclusion::*;
        assert_eq!(classify_confidence_interval(0.051,0.1,0.05).unwrap(),HarnessFsSuperior); assert_eq!(classify_confidence_interval(-0.1,-0.051,0.05).unwrap(),HarnessFsRegression); assert_eq!(classify_confidence_interval(-0.05,0.05,0.05).unwrap(),Tie); assert_eq!(classify_confidence_interval(0.05,0.1,0.05).unwrap(),Inconclusive); assert_eq!(classify_confidence_interval(-0.1,0.0,0.05).unwrap(),Inconclusive);
    }

    #[test]
    fn bootstrap_is_paired_deterministic_and_direction_aware() {
        let fast=[120.0,125.0,130.0,135.0,140.0,145.0,150.0,155.0,160.0,165.0];
        let slow=[100.0;10];
        let higher=paired_bootstrap_confidence_interval(&fast,&slow,MetricDirection::HigherIsBetter,10_000,7).unwrap();
        assert_eq!(higher,paired_bootstrap_confidence_interval(&fast,&slow,MetricDirection::HigherIsBetter,10_000,7).unwrap());
        assert!(higher.0 > 0.05);
        let lower=paired_bootstrap_confidence_interval(&slow,&fast,MetricDirection::LowerIsBetter,10_000,7).unwrap();
        assert!(lower.0 > 0.05);
        assert!(paired_bootstrap_confidence_interval(&[],&[],MetricDirection::HigherIsBetter,10_000,7).is_err());
    }

    #[test]
    fn scored_samples_require_bound_digest_identity_and_timestamp_order() {
        let manifest=run("manifest"); let case=run("case"); let run_id=run("run");
        let seal=PreregistrationSeal { manifest_digest:manifest,sealed_at:"2026-08-11T15:14:59Z".into(),scored_results_not_before:"2026-08-11T15:15:00Z".into() };
        let mut sample=ScoredSampleEnvelope { manifest_digest:manifest,case_id:case,run_id,observed_at:"2026-08-11T15:15:00Z".into() };
        assert!(validate_scored_sample(&seal,case,run_id,&sample).is_ok());
        sample.observed_at="2026-08-11T15:14:59Z".into(); assert!(matches!(validate_scored_sample(&seal,case,run_id,&sample),Err(RunnerError::ScoredBeforeSeal)));
        sample.observed_at="2026-02-30T00:00:00Z".into(); assert!(matches!(validate_scored_sample(&seal,case,run_id,&sample),Err(RunnerError::Malformed(_))));
        sample.observed_at="2026-08-11T15:15:01Z".into(); sample.manifest_digest=run("changed"); assert!(matches!(validate_scored_sample(&seal,case,run_id,&sample),Err(RunnerError::ManifestDigest)));
    }

    #[test]
    fn batched_create_10000_runs_completes_under_500ms_with_at_most_2_fsyncs() {
        use std::time::Instant;
        let path = temp_journal("batch10k");
        let ids: Vec<Digest> = (0u32..10_240u32)
            .map(|i| sha256(&i.to_le_bytes()))
            .collect();
        let t0 = Instant::now();
        let mut runner = Runner::create(&path, ids.iter().copied(), ceiling(), 1_000).unwrap();
        let elapsed = t0.elapsed();
        assert!(
            runner.fsync_count() <= 2,
            "expected <= 2 fsyncs during Runner::create, observed {}",
            runner.fsync_count()
        );
        assert!(
            elapsed.as_millis() < 500,
            "Runner::create(10240) took {} ms (must be < 500 ms)",
            elapsed.as_millis()
        );
        assert_eq!(runner.states().len(), 10_240);
        assert_eq!(runner.path(), path.as_path());

        let first = ids[0];
        runner.start(first, 10, lease()).unwrap();
        let head = runner.journal_head();
        drop(runner);

        let resumed = Runner::resume(&path, 25).unwrap();
        assert_eq!(resumed.states().len(), 10_240);
        assert_eq!(resumed.journal_head(), head);
        assert!(matches!(resumed.state(first), Some(RunState::Running { started_ms: 10, .. })));
        fs::remove_file(path).unwrap();
    }
}
