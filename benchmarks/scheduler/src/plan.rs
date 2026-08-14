use harnessfs_benchmark_runner_core::{
    build_plan, expand_cells, Cell, Digest, PlanRules, ProtocolPlan, RunSpec,
    WorkloadClass as RunnerClass,
};
use harnessfs_benchmark_workloads::{
    inventory, sha256, validate_inventory, ContentDigest, Workload, WorkloadKind,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const PROTOCOL_ID: &str = "hfs-community-competitive-2026q3";
pub const RANDOMIZATION_SEED: u64 = 75_239_429;
pub const PROTECTION_PROFILE: &str = "declared-layout-all-members";
pub const DURABILITY_PROFILE: &str = "stable-all-required-members-v1";

#[derive(Debug)]
pub enum PlanError {
    Workloads(String),
    Runner(String),
    Invariant(String),
}

impl fmt::Display for PlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result { write!(formatter, "{self:?}") }
}
impl std::error::Error for PlanError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExperimentPlan {
    protocol: ProtocolPlan,
    workloads: BTreeMap<String, Workload>,
    runs: BTreeMap<Digest, RunSpec>,
    cells: BTreeMap<Digest, Cell>,
    schedule_digest: ContentDigest,
}

impl ExperimentPlan {
    pub fn community() -> Result<Self, PlanError> {
        let inventory = inventory();
        validate_inventory(&inventory).map_err(|error| PlanError::Workloads(error.to_string()))?;
        let topologies = topologies();
        let systems = systems();
        let runner_workloads: Vec<_> = inventory.iter().map(|workload| (
            workload.id.to_string(),
            if workload.kind == WorkloadKind::Micro { RunnerClass::Micro } else { RunnerClass::Real },
        )).collect();
        let cells = expand_cells(
            PROTOCOL_ID, &topologies, &systems, &runner_workloads,
            &["cold".into(), "warm".into()],
            &["healthy".into(), "one-storage-failure".into(), "repair".into(), "scrub".into()],
            PROTECTION_PROFILE, DURABILITY_PROFILE,
        ).map_err(|error| PlanError::Runner(error.to_string()))?;
        let rules = PlanRules {
            micro_blocks: 7,
            real_repetitions: 10,
            fault_repetitions: 5,
            fault_identities_by_topology: fault_identities(),
            seed: RANDOMIZATION_SEED,
        };
        let protocol = build_plan(cells, &rules)
            .map_err(|error| PlanError::Runner(error.to_string()))?;
        Self::from_protocol(protocol, inventory)
    }

    pub fn from_protocol(
        protocol: ProtocolPlan,
        inventory: Vec<Workload>,
    ) -> Result<Self, PlanError> {
        let workloads: BTreeMap<_, _> = inventory.into_iter()
            .map(|workload| (workload.id.to_string(), workload)).collect();
        if workloads.is_empty() { return Err(PlanError::Invariant("workload inventory is empty".into())); }
        let cells: BTreeMap<_, _> = protocol.cells.iter().cloned().map(|cell| (cell.id(), cell)).collect();
        let runs: BTreeMap<_, _> = protocol.runs.iter().cloned().map(|run| (run.id(), run)).collect();
        if cells.len() != protocol.cells.len() || runs.len() != protocol.runs.len()
            || protocol.schedule.len() != runs.len()
            || protocol.schedule.iter().copied().collect::<BTreeSet<_>>().len() != runs.len()
            || protocol.schedule.iter().any(|run| !runs.contains_key(run))
            || protocol.runs.iter().any(|run| !cells.contains_key(&run.cell_id))
            || protocol.cells.iter().any(|cell| !workloads.contains_key(&cell.workload))
        {
            return Err(PlanError::Invariant("plan identities or schedule are incomplete".into()));
        }
        let mut bytes = Vec::with_capacity(protocol.schedule.len() * 72);
        bytes.extend_from_slice(b"hfs-community-schedule-v1");
        for run in &protocol.schedule {
            let hex = run.to_hex();
            bytes.extend_from_slice(&(hex.len() as u64).to_be_bytes());
            bytes.extend_from_slice(hex.as_bytes());
        }
        let schedule_digest = sha256(&bytes);
        Ok(Self { protocol, workloads, runs, cells, schedule_digest })
    }

    pub fn protocol(&self) -> &ProtocolPlan { &self.protocol }
    pub fn schedule(&self) -> &[Digest] { &self.protocol.schedule }
    pub fn schedule_digest(&self) -> ContentDigest { self.schedule_digest }
    pub fn run(&self, id: Digest) -> Option<&RunSpec> { self.runs.get(&id) }
    pub fn cell(&self, id: Digest) -> Option<&Cell> { self.cells.get(&id) }
    pub fn cell_for_run(&self, id: Digest) -> Option<&Cell> {
        self.run(id).and_then(|run| self.cell(run.cell_id))
    }
    pub fn workload(&self, id: &str) -> Option<&Workload> { self.workloads.get(id) }
}

pub fn systems() -> Vec<String> {
    ["harnessfs-community", "local-nvme", "nfsv4.2", "beegfs", "cephfs"]
        .into_iter().map(str::to_string).collect()
}

pub fn topologies() -> Vec<(String, u32)> {
    [("community-2-storage", 2), ("community-3-storage", 3), ("community-4-storage", 4)]
        .into_iter().map(|(name, count)| (name.into(), count)).collect()
}

pub fn fault_identities() -> BTreeMap<String, Vec<String>> {
    [("community-2-storage", "c2", 2), ("community-3-storage", "c3", 3),
     ("community-4-storage", "c4", 4)].into_iter().map(|(topology, prefix, count)| (
        topology.into(), (0..count).map(|index| format!("{prefix}-storage-{index}")).collect()
    )).collect()
}
