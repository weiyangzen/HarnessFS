//! Reset-before-every-repetition cold/warm cache controller.

#![forbid(unsafe_code)]

use harnessfs_benchmark_workloads::{ContentDigest, VerifiedOutput, Workload};
use std::collections::BTreeSet;
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacheState { Cold, Warm }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacheAction {
    ResetDataset,
    FlushWrites,
    EvictClient,
    EvictServers,
    DropKernelCaches,
    ProbeCold,
    PrimeWarm,
    ProbeWarm,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActionReceipt {
    pub action: CacheAction,
    pub reset_generation: u64,
    pub resident_entries: u64,
    pub canonical_output: Vec<u8>,
}

pub trait CacheBackend {
    fn execute(
        &mut self,
        action: CacheAction,
        run_id: &str,
        workload: &Workload,
    ) -> Result<ActionReceipt, String>;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedCache {
    run_id: String,
    state: CacheState,
    reset_generation: u64,
    warm_output: Option<VerifiedOutput>,
}

impl PreparedCache {
    pub fn run_id(&self) -> &str { &self.run_id }
    pub fn state(&self) -> CacheState { self.state }
    pub fn reset_generation(&self) -> u64 { self.reset_generation }
    pub fn warm_output(&self) -> Option<&VerifiedOutput> { self.warm_output.as_ref() }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CacheError {
    InvalidRunIdentity,
    DuplicateRun(String),
    Backend { action: CacheAction, detail: String },
    WrongReceipt { expected: CacheAction, observed: CacheAction },
    StaleResetGeneration,
    GenerationChanged,
    ColdCacheNotEmpty(u64),
    WarmCacheEmpty,
    WarmOutput(String),
}

impl fmt::Display for CacheError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result { write!(formatter, "{self:?}") }
}
impl std::error::Error for CacheError {}

#[derive(Default)]
pub struct CacheController {
    last_reset_generation: u64,
    prepared_runs: BTreeSet<String>,
}

impl CacheController {
    pub fn resume(
        preparations: impl IntoIterator<Item = (String, u64)>,
    ) -> Result<Self, CacheError> {
        let mut controller = Self::default();
        let mut values: Vec<_> = preparations.into_iter().collect();
        values.sort_by_key(|(_, generation)| *generation);
        for (run, generation) in values {
            if run.is_empty() || generation == 0 || generation <= controller.last_reset_generation
                || !controller.prepared_runs.insert(run.clone())
            {
                return Err(CacheError::DuplicateRun(run));
            }
            controller.last_reset_generation = generation;
        }
        Ok(controller)
    }

    pub fn prepare(
        &mut self,
        run_id: &str,
        state: CacheState,
        workload: &Workload,
        expected_warm_output: ContentDigest,
        backend: &mut impl CacheBackend,
    ) -> Result<PreparedCache, CacheError> {
        if run_id.is_empty() { return Err(CacheError::InvalidRunIdentity); }
        if self.prepared_runs.contains(run_id) {
            return Err(CacheError::DuplicateRun(run_id.into()));
        }
        // An attempted repetition is consumed even when an adapter action
        // fails. The caller must durably publish that failure, never retry it.
        self.prepared_runs.insert(run_id.into());
        let actions: &[CacheAction] = match state {
            CacheState::Cold => &[
                CacheAction::ResetDataset, CacheAction::FlushWrites,
                CacheAction::EvictClient, CacheAction::EvictServers,
                CacheAction::DropKernelCaches, CacheAction::ProbeCold,
            ],
            CacheState::Warm => &[
                CacheAction::ResetDataset, CacheAction::FlushWrites,
                CacheAction::EvictClient, CacheAction::EvictServers,
                CacheAction::DropKernelCaches, CacheAction::ProbeCold,
                CacheAction::PrimeWarm, CacheAction::ProbeWarm,
            ],
        };
        let mut generation = None;
        let mut warm_output = None;
        for action in actions {
            let receipt = backend.execute(*action, run_id, workload)
                .map_err(|detail| CacheError::Backend { action: *action, detail })?;
            if receipt.action != *action {
                return Err(CacheError::WrongReceipt { expected: *action, observed: receipt.action });
            }
            match generation {
                None if receipt.reset_generation == 0
                    || receipt.reset_generation <= self.last_reset_generation =>
                    return Err(CacheError::StaleResetGeneration),
                None => {
                    generation = Some(receipt.reset_generation);
                    self.last_reset_generation = receipt.reset_generation;
                }
                Some(value) if value != receipt.reset_generation =>
                    return Err(CacheError::GenerationChanged),
                Some(_) => {}
            }
            match action {
                CacheAction::ProbeCold if receipt.resident_entries != 0 =>
                    return Err(CacheError::ColdCacheNotEmpty(receipt.resident_entries)),
                CacheAction::PrimeWarm => {
                    warm_output = Some(workload.verify_output(
                        &receipt.canonical_output, expected_warm_output,
                    ).map_err(|error| CacheError::WarmOutput(error.to_string()))?);
                }
                CacheAction::ProbeWarm if receipt.resident_entries == 0 =>
                    return Err(CacheError::WarmCacheEmpty),
                _ => {}
            }
        }
        let reset_generation = generation.expect("every cache plan has actions");
        self.last_reset_generation = reset_generation;
        Ok(PreparedCache { run_id: run_id.into(), state, reset_generation, warm_output })
    }
}
