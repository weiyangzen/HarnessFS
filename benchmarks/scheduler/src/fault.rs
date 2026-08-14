use harnessfs_benchmark_runner_core::{Cell, RunSpec};
use std::collections::BTreeMap;
use std::fmt;

use crate::fault_identities;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FaultAction {
    ResetCluster,
    AssertHealthy,
    FailStorage,
    AssertFailed,
    RestoreStorage,
    BeginRepair,
    BeginScrub,
    ObserveRepair,
    ObserveScrub,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Progress {
    pub completed_bytes: u64,
    pub total_bytes: u64,
    pub done: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FaultReceipt {
    pub action: FaultAction,
    pub topology: String,
    pub storage_identity: Option<String>,
    pub progress: Option<Progress>,
}

pub trait FaultBackend {
    fn execute(
        &mut self,
        action: FaultAction,
        topology: &str,
        storage_identity: Option<&str>,
    ) -> Result<FaultReceipt, String>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProgressKind { Repair, Scrub }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveCondition {
    run_id: String,
    topology: String,
    identity: Option<String>,
    condition: String,
    initial_progress: Option<Progress>,
}

impl ActiveCondition {
    pub fn run_id(&self) -> &str { &self.run_id }
    pub fn topology(&self) -> &str { &self.topology }
    pub fn identity(&self) -> Option<&str> { self.identity.as_deref() }
    pub fn condition(&self) -> &str { &self.condition }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConditionProof {
    run_id: String,
    topology: String,
    identity: Option<String>,
    condition: String,
    progress: Vec<Progress>,
}

impl ConditionProof {
    pub fn run_id(&self) -> &str { &self.run_id }
    pub fn topology(&self) -> &str { &self.topology }
    pub fn identity(&self) -> Option<&str> { self.identity.as_deref() }
    pub fn condition(&self) -> &str { &self.condition }
    pub fn progress(&self) -> &[Progress] { &self.progress }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FaultError {
    UnknownTopology(String),
    InvalidIdentity { topology: String, identity: Option<String> },
    ConditionIdentityMismatch,
    Backend { action: FaultAction, detail: String },
    WrongReceipt(FaultAction),
    ReceiptScope,
    MissingProgress,
    InvalidProgress,
    StalledProgress,
}

impl fmt::Display for FaultError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result { write!(formatter, "{self:?}") }
}
impl std::error::Error for FaultError {}

pub struct FaultScheduler {
    identities: BTreeMap<String, Vec<String>>,
    max_progress_polls: usize,
}

impl Default for FaultScheduler {
    fn default() -> Self { Self { identities: fault_identities(), max_progress_polls: 64 } }
}

impl FaultScheduler {
    pub fn enter(
        &self,
        cell: &Cell,
        run: &RunSpec,
        backend: &mut impl FaultBackend,
    ) -> Result<ActiveCondition, FaultError> {
        let allowed = self.identities.get(&cell.topology)
            .ok_or_else(|| FaultError::UnknownTopology(cell.topology.clone()))?;
        let identity = run.fault_identity.as_deref();
        if cell.requires_fault_identities() {
            if identity.is_none() || !allowed.iter().any(|candidate| Some(candidate.as_str()) == identity) {
                return Err(FaultError::InvalidIdentity { topology: cell.topology.clone(), identity: run.fault_identity.clone() });
            }
        } else if identity.is_some() {
            return Err(FaultError::ConditionIdentityMismatch);
        }
        self.action(backend, FaultAction::ResetCluster, &cell.topology, identity)?;
        self.action(backend, FaultAction::AssertHealthy, &cell.topology, identity)?;
        let initial_progress = match cell.condition.as_str() {
            "healthy" => None,
            "one-storage-failure" => {
                self.action(backend, FaultAction::FailStorage, &cell.topology, identity)?;
                self.action(backend, FaultAction::AssertFailed, &cell.topology, identity)?;
                None
            }
            "repair" => {
                self.action(backend, FaultAction::FailStorage, &cell.topology, identity)?;
                self.action(backend, FaultAction::AssertFailed, &cell.topology, identity)?;
                self.action(backend, FaultAction::RestoreStorage, &cell.topology, identity)?;
                self.action(backend, FaultAction::BeginRepair, &cell.topology, identity)?;
                Some(self.observe(backend, ProgressKind::Repair, &cell.topology, identity)?)
            }
            "scrub" => {
                self.action(backend, FaultAction::BeginScrub, &cell.topology, identity)?;
                Some(self.observe(backend, ProgressKind::Scrub, &cell.topology, identity)?)
            }
            _ => return Err(FaultError::ConditionIdentityMismatch),
        };
        if initial_progress.is_some_and(|progress| progress.done) {
            return Err(FaultError::StalledProgress);
        }
        Ok(ActiveCondition {
            run_id: run.id().to_hex(), topology: cell.topology.clone(),
            identity: run.fault_identity.clone(), condition: cell.condition.clone(), initial_progress,
        })
    }

    pub fn finish(
        &self,
        active: &ActiveCondition,
        backend: &mut impl FaultBackend,
    ) -> Result<ConditionProof, FaultError> {
        let identity = active.identity.as_deref();
        let mut progress = Vec::new();
        match active.condition.as_str() {
            "healthy" => self.action(backend, FaultAction::AssertHealthy, &active.topology, identity)?,
            "one-storage-failure" => {
                self.action(backend, FaultAction::RestoreStorage, &active.topology, identity)?;
                self.action(backend, FaultAction::BeginRepair, &active.topology, identity)?;
                progress = self.drain_progress(backend, ProgressKind::Repair, &active.topology, identity, None)?;
                self.action(backend, FaultAction::AssertHealthy, &active.topology, identity)?;
            }
            "repair" => {
                progress = self.drain_progress(backend, ProgressKind::Repair, &active.topology, identity, active.initial_progress)?;
                self.action(backend, FaultAction::AssertHealthy, &active.topology, identity)?;
            }
            "scrub" => {
                progress = self.drain_progress(backend, ProgressKind::Scrub, &active.topology, identity, active.initial_progress)?;
                self.action(backend, FaultAction::AssertHealthy, &active.topology, identity)?;
            }
            _ => return Err(FaultError::ConditionIdentityMismatch),
        }
        Ok(ConditionProof { run_id: active.run_id.clone(), topology: active.topology.clone(),
                            identity: active.identity.clone(), condition: active.condition.clone(), progress })
    }

    fn drain_progress(
        &self,
        backend: &mut impl FaultBackend,
        kind: ProgressKind,
        topology: &str,
        identity: Option<&str>,
        initial: Option<Progress>,
    ) -> Result<Vec<Progress>, FaultError> {
        let mut values = Vec::new();
        if let Some(value) = initial { validate_progress(value)?; values.push(value); }
        for _ in 0..self.max_progress_polls {
            if values.last().is_some_and(|value| value.done) { break; }
            let next = self.observe(backend, kind, topology, identity)?;
            if let Some(previous) = values.last() {
                if next.total_bytes != previous.total_bytes || next.completed_bytes < previous.completed_bytes {
                    return Err(FaultError::InvalidProgress);
                }
            }
            values.push(next);
        }
        let first = values.first().ok_or(FaultError::MissingProgress)?;
        let last = values.last().ok_or(FaultError::MissingProgress)?;
        if !last.done || last.completed_bytes != last.total_bytes
            || (first.completed_bytes == last.completed_bytes && last.total_bytes != 0)
        {
            return Err(FaultError::StalledProgress);
        }
        Ok(values)
    }

    fn action(
        &self,
        backend: &mut impl FaultBackend,
        action: FaultAction,
        topology: &str,
        identity: Option<&str>,
    ) -> Result<(), FaultError> {
        let receipt = backend.execute(action, topology, identity)
            .map_err(|detail| FaultError::Backend { action, detail })?;
        if receipt.action != action { return Err(FaultError::WrongReceipt(action)); }
        if receipt.topology != topology || receipt.storage_identity.as_deref() != identity
            || receipt.progress.is_some() { return Err(FaultError::ReceiptScope); }
        Ok(())
    }

    fn observe(
        &self,
        backend: &mut impl FaultBackend,
        kind: ProgressKind,
        topology: &str,
        identity: Option<&str>,
    ) -> Result<Progress, FaultError> {
        let action = match kind { ProgressKind::Repair => FaultAction::ObserveRepair,
                                  ProgressKind::Scrub => FaultAction::ObserveScrub };
        let receipt = backend.execute(action, topology, identity)
            .map_err(|detail| FaultError::Backend { action, detail })?;
        if receipt.action != action { return Err(FaultError::WrongReceipt(action)); }
        if receipt.topology != topology || receipt.storage_identity.as_deref() != identity {
            return Err(FaultError::ReceiptScope);
        }
        let progress = receipt.progress.ok_or(FaultError::MissingProgress)?;
        validate_progress(progress)?;
        Ok(progress)
    }
}

fn validate_progress(progress: Progress) -> Result<(), FaultError> {
    if progress.completed_bytes > progress.total_bytes
        || progress.done != (progress.completed_bytes == progress.total_bytes)
    { return Err(FaultError::InvalidProgress); }
    Ok(())
}
