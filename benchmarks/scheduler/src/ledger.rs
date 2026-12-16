use crate::{ActiveCondition, ConditionProof, ExperimentPlan, REQUIRED_METRICS};
use harnessfs_benchmark_cache::PreparedCache;
use harnessfs_benchmark_runner_core::{Cell, Digest, RunSpec};
use harnessfs_benchmark_workloads::{sha256, ContentDigest, VerifiedOutput};
use std::cell::Cell as StdCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

const VERSION: u8 = 1;
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SampleDisposition {
    Admitted,
    Failed,
    TimedOut,
    Excluded,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedSample {
    pub run_id: String,
    pub timing_ns: u64,
    pub expected_content: ContentDigest,
    pub observed_content: ContentDigest,
    pub raw_sample: Vec<u8>,
    pub parser_input: Vec<u8>,
    pub metrics: BTreeMap<String, i128>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LedgerEvent {
    Warmup {
        cell_id: String,
        workload_id: String,
        expected_content: ContentDigest,
        observed_content: ContentDigest,
        reset_generation: u64,
        raw_sample: Vec<u8>,
        parser_input: Vec<u8>,
    },
    WarmupFailed {
        cell_id: String,
        stage: String,
        detail: String,
        raw_sample: Vec<u8>,
        parser_input: Vec<u8>,
    },
    Started {
        run_id: String,
        deadline_ms: u64,
        reset_generation: u64,
    },
    Admitted(AdmittedSample),
    SetupFailed {
        run_id: String,
        stage: String,
        detail: String,
        raw_sample: Vec<u8>,
        parser_input: Vec<u8>,
    },
    Failed {
        run_id: String,
        stage: String,
        detail: String,
        raw_sample: Vec<u8>,
        parser_input: Vec<u8>,
    },
    TimedOut { run_id: String, deadline_ms: u64 },
    Excluded { run_id: String, reason: String, raw_sample: Vec<u8>, parser_input: Vec<u8> },
}

impl LedgerEvent {
    fn run_id(&self) -> Option<&str> {
        match self {
            Self::Warmup { .. } | Self::WarmupFailed { .. } => None,
            Self::Started { run_id, .. } | Self::SetupFailed { run_id, .. }
            | Self::Failed { run_id, .. } | Self::TimedOut { run_id, .. }
            | Self::Excluded { run_id, .. } => Some(run_id),
            Self::Admitted(sample) => Some(&sample.run_id),
        }
    }

    fn disposition(&self) -> Option<SampleDisposition> {
        match self {
            Self::Admitted(_) => Some(SampleDisposition::Admitted),
            Self::SetupFailed { .. } | Self::Failed { .. } => Some(SampleDisposition::Failed),
            Self::TimedOut { .. } => Some(SampleDisposition::TimedOut),
            Self::Excluded { .. } => Some(SampleDisposition::Excluded),
            _ => None,
        }
    }

    fn encode(&self) -> String {
        match self {
            Self::Warmup { cell_id, workload_id, expected_content, observed_content,
                           reset_generation, raw_sample, parser_input } => format!(
                "warmup|{cell_id}|{}|{expected_content}|{observed_content}|{reset_generation}|{}|{}",
                hex(workload_id.as_bytes()), hex(raw_sample), hex(parser_input)),
            Self::WarmupFailed { cell_id, stage, detail, raw_sample, parser_input } => format!(
                "warmup-failed|{cell_id}|{}|{}|{}|{}", hex(stage.as_bytes()),
                hex(detail.as_bytes()), hex(raw_sample), hex(parser_input)),
            Self::Started { run_id, deadline_ms, reset_generation } =>
                format!("started|{run_id}|{deadline_ms}|{reset_generation}"),
            Self::Admitted(sample) => format!(
                "admitted|{}|{}|{}|{}|{}|{}|{}",
                sample.run_id, sample.timing_ns, sample.expected_content,
                sample.observed_content, hex(&sample.raw_sample), hex(&sample.parser_input),
                encode_metrics(&sample.metrics)),
            Self::SetupFailed { run_id, stage, detail, raw_sample, parser_input } => format!(
                "setup-failed|{run_id}|{}|{}|{}|{}", hex(stage.as_bytes()), hex(detail.as_bytes()),
                hex(raw_sample), hex(parser_input)),
            Self::Failed { run_id, stage, detail, raw_sample, parser_input } => format!(
                "failed|{run_id}|{}|{}|{}|{}", hex(stage.as_bytes()), hex(detail.as_bytes()),
                hex(raw_sample), hex(parser_input)),
            Self::TimedOut { run_id, deadline_ms } => format!("timed-out|{run_id}|{deadline_ms}"),
            Self::Excluded { run_id, reason, raw_sample, parser_input } => format!(
                "excluded|{run_id}|{}|{}|{}", hex(reason.as_bytes()), hex(raw_sample), hex(parser_input)),
        }
    }

    fn decode(value: &str) -> Result<Self, LedgerError> {
        let fields: Vec<_> = value.split('|').collect();
        match fields.as_slice() {
            ["warmup", cell, workload, expected, observed, generation, raw, parser] => Ok(Self::Warmup {
                cell_id: valid_id(cell)?, workload_id: text(workload)?,
                expected_content: ContentDigest::from_hex(expected).map_err(|_| LedgerError::Malformed)?,
                observed_content: ContentDigest::from_hex(observed).map_err(|_| LedgerError::Malformed)?,
                reset_generation: number(generation)?, raw_sample: unhex(raw)?, parser_input: unhex(parser)?,
            }),
            ["warmup-failed", cell, stage, detail, raw, parser] => Ok(Self::WarmupFailed {
                cell_id: valid_id(cell)?, stage: text(stage)?, detail: text(detail)?,
                raw_sample: unhex(raw)?, parser_input: unhex(parser)?,
            }),
            ["started", run, deadline, generation] => Ok(Self::Started {
                run_id: valid_id(run)?, deadline_ms: number(deadline)?, reset_generation: number(generation)?,
            }),
            ["admitted", run, timing, expected, observed, raw, parser, metrics] => Ok(Self::Admitted(AdmittedSample {
                run_id: valid_id(run)?, timing_ns: number(timing)?,
                expected_content: ContentDigest::from_hex(expected).map_err(|_| LedgerError::Malformed)?,
                observed_content: ContentDigest::from_hex(observed).map_err(|_| LedgerError::Malformed)?,
                raw_sample: unhex(raw)?, parser_input: unhex(parser)?, metrics: decode_metrics(metrics)?,
            })),
            ["setup-failed", run, stage, detail, raw, parser] => Ok(Self::SetupFailed {
                run_id: valid_id(run)?, stage: text(stage)?, detail: text(detail)?,
                raw_sample: unhex(raw)?, parser_input: unhex(parser)?,
            }),
            ["failed", run, stage, detail, raw, parser] => Ok(Self::Failed {
                run_id: valid_id(run)?, stage: text(stage)?, detail: text(detail)?,
                raw_sample: unhex(raw)?, parser_input: unhex(parser)?,
            }),
            ["timed-out", run, deadline] => Ok(Self::TimedOut {
                run_id: valid_id(run)?, deadline_ms: number(deadline)?,
            }),
            ["excluded", run, reason, raw, parser] => Ok(Self::Excluded {
                run_id: valid_id(run)?, reason: text(reason)?,
                raw_sample: unhex(raw)?, parser_input: unhex(parser)?,
            }),
            _ => Err(LedgerError::Malformed),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum RunEvidenceState {
    Started { deadline_ms: u64, reset_generation: u64 },
    Terminal(SampleDisposition),
}

#[derive(Debug)]
pub enum LedgerError {
    Io(std::io::Error),
    Exists,
    Malformed,
    Chain,
    Digest,
    PlanMismatch,
    UnknownRun(String),
    InvalidTransition(String),
    WrongNextRun,
    MissingWarmup,
    ProofMismatch,
    UnverifiedOutput,
    MissingEvidence,
    MissingMetrics(BTreeSet<String>),
    ClockOverflow,
}

impl fmt::Display for LedgerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result { write!(formatter, "{self:?}") }
}
impl std::error::Error for LedgerError {}
impl From<std::io::Error> for LedgerError { fn from(error: std::io::Error) -> Self { Self::Io(error) } }

pub struct RawSampleLedger {
    path: PathBuf,
    file: File,
    plan_digest: ContentDigest,
    events: Vec<LedgerEvent>,
    warmups: BTreeSet<String>,
    warmup_failures: BTreeSet<String>,
    runs: BTreeMap<String, RunEvidenceState>,
    active_run: Option<(String, u64)>,
    last_reset_generation: u64,
    next_sequence: u64,
    head: ContentDigest,
    fsync_count: u64,
}

#[derive(Default)]
struct StagedLedgerOverlay {
    warmups: BTreeSet<String>,
    warmup_failures: BTreeSet<String>,
    runs: BTreeMap<String, RunEvidenceState>,
    active_run: Option<Option<(String, u64)>>,
    last_reset_generation: Option<u64>,
}

impl RawSampleLedger {
    pub fn create(path: impl AsRef<Path>, plan_digest: ContentDigest) -> Result<Self, LedgerError> {
        let path = path.as_ref().to_path_buf();
        if path.exists() { return Err(LedgerError::Exists); }
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let payload = format!("hfs-raw-sample-ledger-v{VERSION}|{plan_digest}");
        let header = format!("{payload}|{}\n", sha256(payload.as_bytes()));
        let mut file = OpenOptions::new().create_new(true).write(true).append(true).open(&path)?;
        file.write_all(header.as_bytes())?;
        file.sync_all()?;
        let mut fsync_count = 1u64;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            File::open(parent)?.sync_all()?;
            fsync_count += 1;
        }
        Ok(Self {
            path,
            file,
            plan_digest,
            events: Vec::new(),
            warmups: BTreeSet::new(),
            warmup_failures: BTreeSet::new(),
            runs: BTreeMap::new(),
            active_run: None,
            last_reset_generation: 0,
            next_sequence: 0,
            head: ContentDigest::from_hex(GENESIS).expect("genesis digest"),
            fsync_count,
        })
    }

    pub fn resume(path: impl AsRef<Path>, plan_digest: ContentDigest) -> Result<Self, LedgerError> {
        let path = path.as_ref().to_path_buf();
        let mut lines = BufReader::new(File::open(&path)?).lines();
        let header = lines.next().ok_or(LedgerError::Malformed)??;
        let mut header_fields = header.rsplitn(2, '|');
        let header_digest = header_fields.next().ok_or(LedgerError::Malformed)?;
        let header_payload = header_fields.next().ok_or(LedgerError::Malformed)?;
        if sha256(header_payload.as_bytes()).to_hex() != header_digest { return Err(LedgerError::Digest); }
        let expected_header = format!("hfs-raw-sample-ledger-v{VERSION}|{plan_digest}");
        if header_payload != expected_header { return Err(LedgerError::PlanMismatch); }
        let file = OpenOptions::new().append(true).open(&path)?;
        let mut ledger = Self {
            path,
            file,
            plan_digest,
            events: Vec::new(),
            warmups: BTreeSet::new(),
            warmup_failures: BTreeSet::new(),
            runs: BTreeMap::new(),
            active_run: None,
            last_reset_generation: 0,
            next_sequence: 0,
            head: ContentDigest::from_hex(GENESIS).expect("genesis digest"),
            fsync_count: 0,
        };
        for line in lines {
            let line = line?;
            if line.is_empty() { return Err(LedgerError::Malformed); }
            let mut digest_fields = line.rsplitn(2, '|');
            let digest = digest_fields.next().ok_or(LedgerError::Malformed)?;
            let payload = digest_fields.next().ok_or(LedgerError::Malformed)?;
            if sha256(payload.as_bytes()).to_hex() != digest { return Err(LedgerError::Digest); }
            let mut fields = payload.splitn(4, '|');
            if number::<u8>(fields.next().unwrap_or(""))? != VERSION { return Err(LedgerError::Malformed); }
            let sequence: u64 = number(fields.next().unwrap_or(""))?;
            let previous = ContentDigest::from_hex(fields.next().unwrap_or(""))
                .map_err(|_| LedgerError::Malformed)?;
            if sequence != ledger.next_sequence || previous != ledger.head { return Err(LedgerError::Chain); }
            let event = LedgerEvent::decode(fields.next().unwrap_or(""))?;
            let mut overlay = StagedLedgerOverlay::default();
            ledger.validate_and_stage_event(&event, &mut overlay)?;
            ledger.apply_event(event);
            ledger.next_sequence += 1;
            ledger.head = ContentDigest::from_hex(digest).map_err(|_| LedgerError::Malformed)?;
        }
        Ok(ledger)
    }

    pub fn path(&self) -> &Path { &self.path }
    pub fn events(&self) -> &[LedgerEvent] { &self.events }
    pub fn plan_digest(&self) -> ContentDigest { self.plan_digest }
    pub fn fsync_count(&self) -> u64 { self.fsync_count }
    pub fn contains_warmup(&self, cell_id: Digest) -> bool { self.warmups.contains(&cell_id.to_hex()) }
    pub fn run_disposition(&self, run_id: Digest) -> Option<SampleDisposition> {
        match self.runs.get(&run_id.to_hex()) {
            Some(RunEvidenceState::Terminal(value)) => Some(value.clone()),
            _ => None,
        }
    }
    pub fn active_run(&self) -> Option<(&str, u64)> {
        self.active_run.as_ref().map(|(run, deadline)| (run.as_str(), *deadline))
    }

    pub fn append_batch(&mut self, events: impl IntoIterator<Item = LedgerEvent>) -> Result<(), LedgerError> {
        let batch: Vec<LedgerEvent> = events.into_iter().collect();
        if batch.is_empty() {
            return Ok(());
        }
        let mut overlay = StagedLedgerOverlay::default();
        let mut seq = self.next_sequence;
        let mut head = self.head;
        let mut encoded = String::with_capacity(batch.len() * 256);
        for event in &batch {
            self.validate_and_stage_event(event, &mut overlay)?;
            let payload = format!("{VERSION}|{seq}|{head}|{}", event.encode());
            let digest = sha256(payload.as_bytes());
            use fmt::Write as _;
            writeln!(&mut encoded, "{payload}|{digest}").expect("string write");
            seq += 1;
            head = digest;
        }
        self.file.write_all(encoded.as_bytes())?;
        self.file.sync_all()?;
        self.fsync_count += 1;
        for event in batch {
            self.apply_event(event);
        }
        self.next_sequence = seq;
        self.head = head;
        Ok(())
    }

    fn append(&mut self, event: LedgerEvent) -> Result<(), LedgerError> {
        self.append_batch(std::iter::once(event))
    }

    fn effective_last_gen(&self, overlay: &StagedLedgerOverlay) -> u64 {
        overlay.last_reset_generation.unwrap_or(self.last_reset_generation)
    }

    fn effective_active<'a>(&'a self, overlay: &'a StagedLedgerOverlay) -> Option<(&'a str, u64)> {
        match &overlay.active_run {
            Some(Some((r, d))) => Some((r.as_str(), *d)),
            Some(None) => None,
            None => self.active_run(),
        }
    }

    fn effective_run_state<'a>(
        &'a self,
        overlay: &'a StagedLedgerOverlay,
        run_id: &str,
    ) -> Option<&'a RunEvidenceState> {
        overlay.runs.get(run_id).or_else(|| self.runs.get(run_id))
    }

    fn has_warmup(&self, overlay: &StagedLedgerOverlay, cell_id: &str) -> bool {
        overlay.warmups.contains(cell_id) || self.warmups.contains(cell_id)
    }

    fn has_warmup_failure(&self, overlay: &StagedLedgerOverlay, cell_id: &str) -> bool {
        overlay.warmup_failures.contains(cell_id) || self.warmup_failures.contains(cell_id)
    }

    fn validate_and_stage_event(
        &self,
        event: &LedgerEvent,
        overlay: &mut StagedLedgerOverlay,
    ) -> Result<(), LedgerError> {
        match event {
            LedgerEvent::Warmup { cell_id, expected_content, observed_content,
                                  reset_generation, raw_sample, parser_input, workload_id } => {
                valid_id(cell_id)?;
                if self.has_warmup(overlay, cell_id) || self.has_warmup_failure(overlay, cell_id)
                    || workload_id.is_empty() || raw_sample.is_empty()
                    || parser_input.is_empty() || expected_content != observed_content
                    || *reset_generation <= self.effective_last_gen(overlay) {
                    return Err(LedgerError::UnverifiedOutput);
                }
                overlay.warmups.insert(cell_id.clone());
                overlay.last_reset_generation = Some(*reset_generation);
            }
            LedgerEvent::WarmupFailed { cell_id, stage, detail, raw_sample, parser_input } => {
                valid_id(cell_id)?;
                if self.has_warmup(overlay, cell_id) || self.has_warmup_failure(overlay, cell_id)
                    || stage.is_empty() || detail.is_empty()
                    || raw_sample.is_empty() || parser_input.is_empty() {
                    return Err(LedgerError::InvalidTransition(cell_id.clone()));
                }
                overlay.warmup_failures.insert(cell_id.clone());
            }
            LedgerEvent::Started { run_id, deadline_ms, reset_generation } => {
                valid_id(run_id)?;
                if *deadline_ms == 0 || *reset_generation <= self.effective_last_gen(overlay)
                    || self.effective_run_state(overlay, run_id).is_some()
                    || self.effective_active(overlay).is_some() {
                    return Err(LedgerError::InvalidTransition(run_id.clone()));
                }
                overlay.runs.insert(run_id.clone(), RunEvidenceState::Started {
                    deadline_ms: *deadline_ms,
                    reset_generation: *reset_generation,
                });
                overlay.active_run = Some(Some((run_id.clone(), *deadline_ms)));
                overlay.last_reset_generation = Some(*reset_generation);
            }
            LedgerEvent::Admitted(sample) => {
                self.require_started_with_overlay(overlay, &sample.run_id)?;
                if sample.timing_ns == 0 || sample.raw_sample.is_empty() || sample.parser_input.is_empty()
                    || sample.expected_content != sample.observed_content {
                    return Err(LedgerError::UnverifiedOutput);
                }
                if sample.metrics.len() != REQUIRED_METRICS.len()
                    || REQUIRED_METRICS.iter().any(|m| !sample.metrics.contains_key(*m))
                {
                    let required: BTreeSet<_> = REQUIRED_METRICS.iter().map(|v| v.to_string()).collect();
                    let observed: BTreeSet<_> = sample.metrics.keys().cloned().collect();
                    return Err(LedgerError::MissingMetrics(required.difference(&observed).cloned().collect()));
                }
                overlay.runs.insert(sample.run_id.clone(), RunEvidenceState::Terminal(SampleDisposition::Admitted));
                overlay.active_run = Some(None);
            }
            LedgerEvent::SetupFailed { run_id, stage, detail, raw_sample, parser_input } => {
                valid_id(run_id)?;
                if self.effective_run_state(overlay, run_id).is_some()
                    || self.effective_active(overlay).is_some()
                    || stage.is_empty() || detail.is_empty() || raw_sample.is_empty() || parser_input.is_empty() {
                    return Err(LedgerError::InvalidTransition(run_id.clone()));
                }
                overlay.runs.insert(run_id.clone(), RunEvidenceState::Terminal(SampleDisposition::Failed));
            }
            LedgerEvent::Failed { run_id, stage, detail, raw_sample, parser_input } => {
                self.require_started_with_overlay(overlay, run_id)?;
                if stage.is_empty() || detail.is_empty() || raw_sample.is_empty() || parser_input.is_empty() {
                    return Err(LedgerError::MissingEvidence);
                }
                overlay.runs.insert(run_id.clone(), RunEvidenceState::Terminal(SampleDisposition::Failed));
                overlay.active_run = Some(None);
            }
            LedgerEvent::TimedOut { run_id, deadline_ms } => {
                match self.effective_run_state(overlay, run_id) {
                    Some(RunEvidenceState::Started { deadline_ms: expected, .. }) if expected == deadline_ms => {}
                    _ => return Err(LedgerError::InvalidTransition(run_id.clone())),
                }
                overlay.runs.insert(run_id.clone(), RunEvidenceState::Terminal(SampleDisposition::TimedOut));
                overlay.active_run = Some(None);
            }
            LedgerEvent::Excluded { run_id, reason, raw_sample, parser_input } => {
                self.require_started_with_overlay(overlay, run_id)?;
                if reason.is_empty() || raw_sample.is_empty() || parser_input.is_empty() {
                    return Err(LedgerError::MissingEvidence);
                }
                overlay.runs.insert(run_id.clone(), RunEvidenceState::Terminal(SampleDisposition::Excluded));
                overlay.active_run = Some(None);
            }
        }
        Ok(())
    }

    fn require_started_with_overlay(
        &self,
        overlay: &StagedLedgerOverlay,
        run: &str,
    ) -> Result<(), LedgerError> {
        match self.effective_run_state(overlay, run) {
            Some(RunEvidenceState::Started { .. }) => Ok(()),
            _ => Err(LedgerError::InvalidTransition(run.into())),
        }
    }

    fn apply_event(&mut self, event: LedgerEvent) {
        match &event {
            LedgerEvent::Warmup { cell_id, reset_generation, .. } => {
                self.warmups.insert(cell_id.clone());
                self.last_reset_generation = *reset_generation;
            }
            LedgerEvent::WarmupFailed { cell_id, .. } => {
                self.warmup_failures.insert(cell_id.clone());
            }
            LedgerEvent::Started { run_id, deadline_ms, reset_generation } => {
                self.runs.insert(run_id.clone(), RunEvidenceState::Started {
                    deadline_ms: *deadline_ms,
                    reset_generation: *reset_generation,
                });
                self.active_run = Some((run_id.clone(), *deadline_ms));
                self.last_reset_generation = *reset_generation;
            }
            terminal => {
                if let (Some(run), Some(disposition)) = (terminal.run_id(), terminal.disposition()) {
                    if self.active_run.as_ref().is_some_and(|(active, _)| active == run) {
                        self.active_run = None;
                    }
                    self.runs.insert(run.into(), RunEvidenceState::Terminal(disposition));
                }
            }
        }
        self.events.push(event);
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NextWork {
    Warmup(Cell),
    BlockedWarmup(Cell),
    Scored { run_id: Digest, run: RunSpec, cell: Cell },
    Active { run_id: Digest, deadline_ms: u64 },
    Complete,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompletionIssue {
    MissingWarmup(Digest), WarmupFailed(Digest), MissingRun(Digest), Failed(Digest), TimedOut(Digest), Excluded(Digest), Active(Digest),
}

pub struct DurableScheduler {
    plan: ExperimentPlan,
    ledger: RawSampleLedger,
    schedule_cursor: StdCell<usize>,
}

impl DurableScheduler {
    pub fn create(path: impl AsRef<Path>, plan: ExperimentPlan) -> Result<Self, LedgerError> {
        let digest = plan.schedule_digest();
        Ok(Self {
            plan,
            ledger: RawSampleLedger::create(path, digest)?,
            schedule_cursor: StdCell::new(0),
        })
    }

    pub fn resume(path: impl AsRef<Path>, plan: ExperimentPlan, now_ms: u64) -> Result<Self, LedgerError> {
        let digest = plan.schedule_digest();
        let mut scheduler = Self {
            plan,
            ledger: RawSampleLedger::resume(path, digest)?,
            schedule_cursor: StdCell::new(0),
        };
        scheduler.validate_known_identities()?;
        scheduler.expire(now_ms)?;
        Ok(scheduler)
    }

    pub fn plan(&self) -> &ExperimentPlan { &self.plan }
    pub fn ledger(&self) -> &RawSampleLedger { &self.ledger }
    pub fn fsync_count(&self) -> u64 { self.ledger.fsync_count() }

    pub fn record_batch(&mut self, events: impl IntoIterator<Item = LedgerEvent>) -> Result<(), LedgerError> {
        let batch: Vec<LedgerEvent> = events.into_iter().collect();
        for event in &batch {
            if let Some(run) = event.run_id() {
                let digest = Digest::from_hex(run).map_err(|_| LedgerError::Malformed)?;
                if self.plan.run(digest).is_none() {
                    return Err(LedgerError::UnknownRun(run.into()));
                }
            }
            if let LedgerEvent::Warmup { cell_id, .. } | LedgerEvent::WarmupFailed { cell_id, .. } = event {
                let digest = Digest::from_hex(cell_id).map_err(|_| LedgerError::Malformed)?;
                if self.plan.cell(digest).is_none() {
                    return Err(LedgerError::UnknownRun(cell_id.into()));
                }
            }
        }
        self.ledger.append_batch(batch)
    }

    pub fn next(&self) -> Result<NextWork, LedgerError> {
        if let Some((run, deadline_ms)) = self.ledger.active_run() {
            return Ok(NextWork::Active { run_id: Digest::from_hex(run)
                .map_err(|_| LedgerError::Malformed)?, deadline_ms });
        }
        let schedule = self.plan.schedule();
        let mut cursor = self.schedule_cursor.get();
        while cursor < schedule.len() {
            let run_id = schedule[cursor];
            let run_hex = run_id.to_hex();
            if self.ledger.runs.contains_key(&run_hex) {
                cursor += 1;
                self.schedule_cursor.set(cursor);
                continue;
            }
            self.schedule_cursor.set(cursor);
            let run = self.plan.run(run_id).ok_or(LedgerError::UnknownRun(run_hex))?;
            let cell = self.plan.cell(run.cell_id).ok_or_else(|| LedgerError::UnknownRun(run.cell_id.to_hex()))?;
            let cell_hex = cell.id().to_hex();
            if self.ledger.warmup_failures.contains(&cell_hex) {
                return Ok(NextWork::BlockedWarmup(cell.clone()));
            }
            if !self.ledger.warmups.contains(&cell_hex) {
                return Ok(NextWork::Warmup(cell.clone()));
            }
            return Ok(NextWork::Scored { run_id, run: run.clone(), cell: cell.clone() });
        }
        Ok(NextWork::Complete)
    }

    pub fn record_warmup(
        &mut self,
        cell: &Cell,
        output: &VerifiedOutput,
        cache: &PreparedCache,
        raw_sample: Vec<u8>,
        parser_input: Vec<u8>,
    ) -> Result<(), LedgerError> {
        let expected_run = format!("warmup-{}", cell.id().to_hex());
        if self.plan.cell(cell.id()) != Some(cell) || output.workload_id() != cell.workload
            || cache.run_id() != expected_run || cache.state() != cache_state(&cell.cache_state)? {
            return Err(LedgerError::ProofMismatch);
        }
        self.ledger.append(LedgerEvent::Warmup {
            cell_id: cell.id().to_hex(), workload_id: cell.workload.clone(),
            expected_content: output.expected(), observed_content: output.observed(),
            reset_generation: cache.reset_generation(), raw_sample, parser_input,
        })
    }

    pub fn fail_warmup(
        &mut self,
        cell: &Cell,
        stage: impl Into<String>,
        detail: impl Into<String>,
        raw_sample: Vec<u8>,
        parser_input: Vec<u8>,
    ) -> Result<(), LedgerError> {
        if self.plan.cell(cell.id()) != Some(cell) { return Err(LedgerError::ProofMismatch); }
        self.ledger.append(LedgerEvent::WarmupFailed {
            cell_id: cell.id().to_hex(), stage: stage.into(), detail: detail.into(),
            raw_sample, parser_input,
        })
    }

    pub fn start(
        &mut self,
        run_id: Digest,
        now_ms: u64,
        timeout_ms: u64,
        cache: &PreparedCache,
        condition: &ActiveCondition,
    ) -> Result<(), LedgerError> {
        let (expected, run, cell) = match self.next()? {
            NextWork::Scored { run_id, run, cell } => (run_id, run, cell),
            NextWork::Warmup(_) | NextWork::BlockedWarmup(_) => return Err(LedgerError::MissingWarmup),
            _ => return Err(LedgerError::WrongNextRun),
        };
        let cache_state = cache_state(&cell.cache_state)?;
        if expected != run_id || cache.run_id() != run_id.to_hex() || cache.state() != cache_state
            || condition.run_id() != run_id.to_hex() || condition.topology() != cell.topology
            || condition.condition() != cell.condition || condition.identity() != run.fault_identity.as_deref() {
            return Err(LedgerError::ProofMismatch);
        }
        let deadline_ms = now_ms.checked_add(timeout_ms).ok_or(LedgerError::ClockOverflow)?;
        if timeout_ms == 0 { return Err(LedgerError::ClockOverflow); }
        self.ledger.append(LedgerEvent::Started {
            run_id: run_id.to_hex(), deadline_ms, reset_generation: cache.reset_generation(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn admit(
        &mut self,
        run_id: Digest,
        output: &VerifiedOutput,
        condition: &ConditionProof,
        timing_ns: u64,
        raw_sample: Vec<u8>,
        parser_input: Vec<u8>,
        metrics: BTreeMap<String, i128>,
    ) -> Result<(), LedgerError> {
        let cell = self.plan.cell_for_run(run_id).ok_or_else(|| LedgerError::UnknownRun(run_id.to_hex()))?;
        if output.workload_id() != cell.workload || !self.condition_matches(run_id, condition) {
            return Err(LedgerError::ProofMismatch);
        }
        self.ledger.append(LedgerEvent::Admitted(AdmittedSample {
            run_id: run_id.to_hex(), timing_ns, expected_content: output.expected(),
            observed_content: output.observed(), raw_sample, parser_input, metrics,
        }))
    }

    pub fn fail_setup(
        &mut self,
        run: Digest,
        stage: impl Into<String>,
        detail: impl Into<String>,
        raw_sample: Vec<u8>,
        parser_input: Vec<u8>,
    ) -> Result<(), LedgerError> {
        match self.next()? {
            NextWork::Scored { run_id, .. } if run_id == run => {}
            _ => return Err(LedgerError::WrongNextRun),
        }
        self.ledger.append(LedgerEvent::SetupFailed {
            run_id: run.to_hex(), stage: stage.into(), detail: detail.into(), raw_sample, parser_input,
        })
    }
    pub fn fail(&mut self, run: Digest, condition: &ConditionProof, stage: impl Into<String>, detail: impl Into<String>, raw_sample: Vec<u8>, parser_input: Vec<u8>) -> Result<(), LedgerError> {
        if !self.condition_matches(run, condition) { return Err(LedgerError::ProofMismatch); }
        self.ledger.append(LedgerEvent::Failed { run_id: run.to_hex(), stage: stage.into(), detail: detail.into(), raw_sample, parser_input })
    }
    pub fn fail_active(&mut self, run: Digest, condition: &ActiveCondition, stage: impl Into<String>, detail: impl Into<String>, raw_sample: Vec<u8>, parser_input: Vec<u8>) -> Result<(), LedgerError> {
        if !self.active_condition_matches(run, condition) { return Err(LedgerError::ProofMismatch); }
        self.ledger.append(LedgerEvent::Failed { run_id: run.to_hex(), stage: stage.into(),
            detail: detail.into(), raw_sample, parser_input })
    }
    pub fn exclude(&mut self, run: Digest, condition: &ConditionProof, reason: impl Into<String>, raw_sample: Vec<u8>, parser_input: Vec<u8>) -> Result<(), LedgerError> {
        if !self.condition_matches(run, condition) { return Err(LedgerError::ProofMismatch); }
        self.ledger.append(LedgerEvent::Excluded { run_id: run.to_hex(), reason: reason.into(), raw_sample, parser_input })
    }
    pub fn expire(&mut self, now_ms: u64) -> Result<bool, LedgerError> {
        let expired = self.ledger.active_run().and_then(|(run, deadline)|
            (now_ms >= deadline).then(|| (run.to_string(), deadline)));
        if let Some((run_id, deadline_ms)) = expired {
            self.ledger.append(LedgerEvent::TimedOut { run_id, deadline_ms })?;
            return Ok(true);
        }
        Ok(false)
    }

    pub fn completion_audit(&self) -> Vec<CompletionIssue> {
        let mut issues = Vec::new();
        for cell in &self.plan.protocol().cells {
            if self.ledger.warmup_failures.contains(&cell.id().to_hex()) {
                issues.push(CompletionIssue::WarmupFailed(cell.id()));
            } else if !self.ledger.contains_warmup(cell.id()) {
                issues.push(CompletionIssue::MissingWarmup(cell.id()));
            }
        }
        for run in &self.plan.protocol().runs {
            match self.ledger.runs.get(&run.id().to_hex()) {
                None => issues.push(CompletionIssue::MissingRun(run.id())),
                Some(RunEvidenceState::Started { .. }) => issues.push(CompletionIssue::Active(run.id())),
                Some(RunEvidenceState::Terminal(SampleDisposition::Failed)) => issues.push(CompletionIssue::Failed(run.id())),
                Some(RunEvidenceState::Terminal(SampleDisposition::TimedOut)) => issues.push(CompletionIssue::TimedOut(run.id())),
                Some(RunEvidenceState::Terminal(SampleDisposition::Excluded)) => issues.push(CompletionIssue::Excluded(run.id())),
                Some(RunEvidenceState::Terminal(SampleDisposition::Admitted)) => {}
            }
        }
        issues.sort_by_key(|issue| format!("{issue:?}"));
        issues
    }

    fn validate_known_identities(&self) -> Result<(), LedgerError> {
        for event in self.ledger.events() {
            if let Some(run) = event.run_id() {
                let digest = Digest::from_hex(run).map_err(|_| LedgerError::Malformed)?;
                if self.plan.run(digest).is_none() { return Err(LedgerError::UnknownRun(run.into())); }
            }
            if let LedgerEvent::Warmup { cell_id, .. } | LedgerEvent::WarmupFailed { cell_id, .. } = event {
                let digest = Digest::from_hex(cell_id).map_err(|_| LedgerError::Malformed)?;
                if self.plan.cell(digest).is_none() { return Err(LedgerError::UnknownRun(cell_id.into())); }
            }
        }
        Ok(())
    }

    fn condition_matches(&self, run_id: Digest, proof: &ConditionProof) -> bool {
        let Some(run) = self.plan.run(run_id) else { return false; };
        let Some(cell) = self.plan.cell(run.cell_id) else { return false; };
        proof.run_id() == run_id.to_hex() && proof.topology() == cell.topology
            && proof.condition() == cell.condition && proof.identity() == run.fault_identity.as_deref()
    }

    fn active_condition_matches(&self, run_id: Digest, proof: &ActiveCondition) -> bool {
        let Some(run) = self.plan.run(run_id) else { return false; };
        let Some(cell) = self.plan.cell(run.cell_id) else { return false; };
        proof.run_id() == run_id.to_hex() && proof.topology() == cell.topology
            && proof.condition() == cell.condition && proof.identity() == run.fault_identity.as_deref()
    }
}

fn valid_id(value: &str) -> Result<String, LedgerError> {
    if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()) {
        Ok(value.into())
    } else { Err(LedgerError::Malformed) }
}
fn number<T: std::str::FromStr>(value: &str) -> Result<T, LedgerError> {
    value.parse().map_err(|_| LedgerError::Malformed)
}
fn hex(bytes: &[u8]) -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() }
fn unhex(value: &str) -> Result<Vec<u8>, LedgerError> {
    if value.len() % 2 != 0 { return Err(LedgerError::Malformed); }
    (0..value.len()).step_by(2).map(|index|
        u8::from_str_radix(&value[index..index+2], 16).map_err(|_| LedgerError::Malformed)).collect()
}
fn text(value: &str) -> Result<String, LedgerError> {
    String::from_utf8(unhex(value)?).map_err(|_| LedgerError::Malformed)
}
fn encode_metrics(metrics: &BTreeMap<String, i128>) -> String {
    metrics.iter().map(|(name, value)| format!("{}:{value}", hex(name.as_bytes())))
        .collect::<Vec<_>>().join(",")
}
fn decode_metrics(value: &str) -> Result<BTreeMap<String, i128>, LedgerError> {
    if value.is_empty() { return Ok(BTreeMap::new()); }
    let mut metrics = BTreeMap::new();
    for field in value.split(',') {
        let (name, number_value) = field.split_once(':').ok_or(LedgerError::Malformed)?;
        if metrics.insert(text(name)?, number(number_value)?).is_some() { return Err(LedgerError::Malformed); }
    }
    Ok(metrics)
}

fn cache_state(value: &str) -> Result<harnessfs_benchmark_cache::CacheState, LedgerError> {
    match value {
        "cold" => Ok(harnessfs_benchmark_cache::CacheState::Cold),
        "warm" => Ok(harnessfs_benchmark_cache::CacheState::Warm),
        _ => Err(LedgerError::ProofMismatch),
    }
}
