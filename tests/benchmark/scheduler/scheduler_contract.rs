use harnessfs_benchmark_cache::{
    ActionReceipt, CacheAction, CacheBackend, CacheController, CacheState,
};
use harnessfs_benchmark_runner_core::{
    build_plan, expand_cells, PlanRules, WorkloadClass,
};
use harnessfs_benchmark_scheduler::*;
use harnessfs_benchmark_workloads::{inventory, sha256, Workload};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

struct CacheFixture {
    generation: u64,
    actions: Vec<CacheAction>,
    content: Vec<u8>,
}

impl CacheBackend for CacheFixture {
    fn execute(&mut self, action: CacheAction, _run: &str, _workload: &Workload) -> Result<ActionReceipt, String> {
        self.actions.push(action);
        Ok(ActionReceipt {
            action, reset_generation: self.generation,
            resident_entries: if action == CacheAction::ProbeWarm { 64 } else { 0 },
            canonical_output: if action == CacheAction::PrimeWarm { self.content.clone() } else { Vec::new() },
        })
    }
}

struct FaultFixture {
    actions: Vec<FaultAction>,
    progress: VecDeque<Progress>,
    stalled: bool,
}

impl FaultFixture {
    fn healthy() -> Self { Self { actions: Vec::new(), progress: VecDeque::new(), stalled: false } }
}

impl FaultBackend for FaultFixture {
    fn execute(&mut self, action: FaultAction, topology: &str, identity: Option<&str>) -> Result<FaultReceipt, String> {
        self.actions.push(action);
        if matches!(action, FaultAction::BeginRepair | FaultAction::BeginScrub) {
            self.progress = if self.stalled {
                std::iter::repeat(Progress { completed_bytes: 0, total_bytes: 100, done: false }).take(70).collect()
            } else {
                [Progress { completed_bytes: 0, total_bytes: 100, done: false },
                 Progress { completed_bytes: 50, total_bytes: 100, done: false },
                 Progress { completed_bytes: 100, total_bytes: 100, done: true }].into_iter().collect()
            };
        }
        let progress = if matches!(action, FaultAction::ObserveRepair | FaultAction::ObserveScrub) {
            self.progress.pop_front()
        } else { None };
        Ok(FaultReceipt { action, topology: topology.into(),
                          storage_identity: identity.map(str::to_string), progress })
    }
}

#[test]
fn community_plan_enumerates_every_frozen_cell_run_and_identity() {
    let first = ExperimentPlan::community().unwrap();
    let second = ExperimentPlan::community().unwrap();
    assert_eq!(first.protocol().cells.len(), 1_920);
    assert_eq!(first.protocol().runs.len(), 26_040);
    assert_eq!(first.schedule().len(), 26_040);
    assert_eq!(first.schedule_digest(), second.schedule_digest());
    assert_eq!(first.schedule(), second.schedule());
    assert_eq!(first.schedule().iter().copied().collect::<BTreeSet<_>>().len(), 26_040);

    let cells: BTreeSet<_> = first.protocol().cells.iter().map(|cell| (
        cell.topology.clone(), cell.storage_count, cell.system.clone(), cell.workload.clone(),
        cell.cache_state.clone(), cell.condition.clone(),
    )).collect();
    assert_eq!(cells.len(), 1_920);
    for (topology, storage_count) in topologies() {
        for system in systems() {
            for workload in inventory() {
                for cache in ["cold", "warm"] {
                    for condition in ["healthy", "one-storage-failure", "repair", "scrub"] {
                        assert!(cells.contains(&(topology.clone(), storage_count, system.clone(),
                            workload.id.into(), cache.into(), condition.into())));
                    }
                }
            }
        }
    }
    let expected_identities: BTreeSet<_> = fault_identities().into_iter()
        .flat_map(|(topology, values)| values.into_iter().map(move |identity| (topology.clone(), identity)))
        .collect();
    let cell_topology: BTreeMap<_, _> = first.protocol().cells.iter()
        .map(|cell| (cell.id(), cell.topology.clone())).collect();
    let observed: BTreeSet<_> = first.protocol().runs.iter().filter_map(|run|
        run.fault_identity.as_ref().map(|identity| (cell_topology[&run.cell_id].clone(), identity.clone()))).collect();
    assert_eq!(observed, expected_identities);
}

#[test]
fn cold_and_warm_cache_states_require_fresh_reset_and_verified_priming() {
    let workload = &inventory()[0];
    let content = b"warm verified bytes".to_vec();
    let expected = sha256(&content);
    let mut controller = CacheController::default();
    let mut cold = CacheFixture { generation: 1, actions: Vec::new(), content: content.clone() };
    let proof = controller.prepare("run-cold", CacheState::Cold, workload, expected, &mut cold).unwrap();
    assert_eq!(proof.state(), CacheState::Cold);
    assert_eq!(cold.actions, [CacheAction::ResetDataset, CacheAction::FlushWrites,
        CacheAction::EvictClient, CacheAction::EvictServers, CacheAction::DropKernelCaches,
        CacheAction::ProbeCold]);

    let mut warm = CacheFixture { generation: 2, actions: Vec::new(), content: content.clone() };
    let proof = controller.prepare("run-warm", CacheState::Warm, workload, expected, &mut warm).unwrap();
    assert!(proof.warm_output().is_some());
    assert_eq!(warm.actions.last(), Some(&CacheAction::ProbeWarm));
    assert!(controller.prepare("run-warm", CacheState::Warm, workload, expected, &mut warm).is_err());
    let mut stale = CacheFixture { generation: 2, actions: Vec::new(), content: content.clone() };
    assert!(controller.prepare("run-next", CacheState::Cold, workload, expected, &mut stale).is_err());
    let mut corrupt = CacheFixture { generation: 1, actions: Vec::new(), content: b"bad".to_vec() };
    let mut failed = CacheController::default();
    assert!(failed.prepare("corrupt", CacheState::Warm, workload, expected, &mut corrupt).is_err());
    assert!(failed.prepare("corrupt", CacheState::Warm, workload, expected, &mut corrupt).is_err());
}

#[test]
fn every_topology_storage_identity_completes_failure_repair_and_scrub() {
    let plan = ExperimentPlan::community().unwrap();
    let scheduler = FaultScheduler::default();
    let mut covered = BTreeSet::new();
    for run in &plan.protocol().runs {
        let cell = plan.cell(run.cell_id).unwrap();
        let Some(identity) = run.fault_identity.as_ref() else { continue; };
        let key = (cell.topology.clone(), cell.condition.clone(), identity.clone());
        if !covered.insert(key) { continue; }
        let mut backend = FaultFixture::healthy();
        let active = scheduler.enter(cell, run, &mut backend).unwrap();
        let proof = scheduler.finish(&active, &mut backend).unwrap();
        assert_eq!(proof.identity(), Some(identity.as_str()));
        assert_eq!(proof.progress().last().unwrap().done, true);
    }
    assert_eq!(covered.len(), 27);

    let (run, cell) = plan.protocol().runs.iter().find_map(|run| {
        let cell = plan.cell(run.cell_id).unwrap();
        (cell.condition == "repair").then_some((run, cell))
    }).unwrap();
    let mut stalled = FaultFixture::healthy(); stalled.stalled = true;
    let active = scheduler.enter(cell, run, &mut stalled).unwrap();
    assert_eq!(scheduler.finish(&active, &mut stalled).unwrap_err(), FaultError::StalledProgress);
}

#[test]
fn raw_ledger_resumes_active_case_without_duplication_and_retains_outcomes() {
    let plan = fixture_plan();
    let path = temp_path("ledger");
    let mut scheduler = DurableScheduler::create(&path, plan.clone()).unwrap();
    let (cell, run_id, run) = next_ready(&mut scheduler);
    let workload = plan.workload(&cell.workload).unwrap();
    let content = b"verified output".to_vec();
    let expected = sha256(&content);
    let warmup = workload.verify_output(&content, expected).unwrap();
    let mut warm_cache_backend = CacheFixture { generation: 1, actions: Vec::new(), content: content.clone() };
    let warm_cache = CacheController::default().prepare(&format!("warmup-{}", cell.id().to_hex()),
        CacheState::Cold, workload, expected, &mut warm_cache_backend).unwrap();
    scheduler.record_warmup(&cell, &warmup, &warm_cache, b"warm raw".to_vec(), b"warm parser".to_vec()).unwrap();
    let NextWork::Scored { .. } = scheduler.next().unwrap() else { panic!("expected scored case") };
    let mut cache_backend = CacheFixture { generation: 2, actions: Vec::new(), content: content.clone() };
    let cache = CacheController::default().prepare(&run_id.to_hex(), CacheState::Cold,
        workload, expected, &mut cache_backend).unwrap();
    let mut fault_backend = FaultFixture::healthy();
    let active = FaultScheduler::default().enter(&cell, &run, &mut fault_backend).unwrap();
    scheduler.start(run_id, 10, 100, &cache, &active).unwrap();
    drop(scheduler);

    let mut resumed = DurableScheduler::resume(&path, plan.clone(), 50).unwrap();
    assert!(matches!(resumed.next().unwrap(), NextWork::Active { run_id: id, .. } if id == run_id));
    assert!(!resumed.expire(109).unwrap());
    assert!(resumed.expire(110).unwrap());
    assert_eq!(resumed.ledger().run_disposition(run_id), Some(SampleDisposition::TimedOut));
    drop(resumed);
    let resumed = DurableScheduler::resume(&path, plan.clone(), 200).unwrap();
    assert!(!matches!(resumed.next().unwrap(), NextWork::Active { run_id: id, .. } if id == run_id));
    assert!(resumed.ledger().events().iter().any(|event|
        matches!(event, LedgerEvent::TimedOut { run_id: id, .. } if id == &run_id.to_hex())));
    drop(resumed);
    let mut corrupted = fs::read(&path).unwrap();
    let digest_byte = corrupted.len() - 2;
    corrupted[digest_byte] = if corrupted[digest_byte] == b'0' { b'1' } else { b'0' };
    fs::write(&path, corrupted).unwrap();
    assert!(DurableScheduler::resume(&path, plan, 200).is_err());
    fs::remove_file(path).unwrap();
}

#[test]
fn timing_is_admitted_only_after_content_metrics_cache_and_repair_proofs() {
    let plan = fixture_plan();
    let path = temp_path("admit");
    let mut scheduler = DurableScheduler::create(&path, plan.clone()).unwrap();
    let (cell, run_id, run) = next_ready(&mut scheduler);
    let workload = plan.workload(&cell.workload).unwrap();
    let content = b"verified scored content".to_vec();
    let expected = sha256(&content);
    let output = workload.verify_output(&content, expected).unwrap();
    let mut warm_cache_backend = CacheFixture { generation: 9, actions: Vec::new(), content: content.clone() };
    let warm_cache = CacheController::default().prepare(&format!("warmup-{}", cell.id().to_hex()),
        CacheState::Cold, workload, expected, &mut warm_cache_backend).unwrap();
    scheduler.record_warmup(&cell, &output, &warm_cache, b"warm raw".to_vec(), b"warm parser".to_vec()).unwrap();
    let mut cache_backend = CacheFixture { generation: 10, actions: Vec::new(), content: content.clone() };
    let cache = CacheController::default().prepare(&run_id.to_hex(), CacheState::Cold,
        workload, expected, &mut cache_backend).unwrap();
    let mut fault_backend = FaultFixture::healthy();
    let faults = FaultScheduler::default();
    let active = faults.enter(&cell, &run, &mut fault_backend).unwrap();
    scheduler.start(run_id, 1, 100, &cache, &active).unwrap();
    let proof = faults.finish(&active, &mut fault_backend).unwrap();
    assert!(scheduler.admit(run_id, &output, &proof, 0, b"raw".to_vec(), b"parser".to_vec(), metrics()).is_err());
    let mut incomplete = metrics(); incomplete.remove(REQUIRED_METRICS[0]);
    assert!(scheduler.admit(run_id, &output, &proof, 50, b"raw".to_vec(), b"parser".to_vec(), incomplete).is_err());
    scheduler.admit(run_id, &output, &proof, 50, b"raw bytes".to_vec(), b"parser bytes".to_vec(), metrics()).unwrap();
    assert!(scheduler.admit(run_id, &output, &proof, 51, b"again".to_vec(), b"again".to_vec(), metrics()).is_err());
    let admitted = scheduler.ledger().events().iter().find_map(|event|
        if let LedgerEvent::Admitted(sample) = event { Some(sample) } else { None }).unwrap();
    assert_eq!(admitted.raw_sample, b"raw bytes");
    assert_eq!(admitted.parser_input, b"parser bytes");
    drop(scheduler);
    assert!(DurableScheduler::resume(&path, plan, 500).is_ok());
    fs::remove_file(path).unwrap();
}

#[test]
fn warmup_setup_run_failures_and_exclusions_are_durable_and_never_replaced() {
    let plan = fixture_plan();
    let path = temp_path("outcomes");
    let content = b"outcome fixture".to_vec();
    let expected = sha256(&content);
    let mut scheduler = DurableScheduler::create(&path, plan.clone()).unwrap();

    let NextWork::Warmup(blocked_cell) = scheduler.next().unwrap() else { panic!("warmup") };
    scheduler.fail_warmup(&blocked_cell, "workload", "warm-up failed",
        b"warm failure raw".to_vec(), b"warm failure parser".to_vec()).unwrap();
    assert!(matches!(scheduler.next().unwrap(), NextWork::BlockedWarmup(cell) if cell == blocked_cell));
    assert!(scheduler.completion_audit().contains(&CompletionIssue::WarmupFailed(blocked_cell.id())));
    drop(scheduler);
    let resumed = DurableScheduler::resume(&path, plan.clone(), 0).unwrap();
    assert!(matches!(resumed.next().unwrap(), NextWork::BlockedWarmup(_)));
    drop(resumed);
    fs::remove_file(&path).unwrap();

    let path = temp_path("terminal-outcomes");
    let mut scheduler = DurableScheduler::create(&path, plan.clone()).unwrap();
    let mut generation = 0;
    let (cell, setup_run, _) = ready_scored(&mut scheduler, &content, expected, &mut generation);
    scheduler.fail_setup(setup_run, "cache-reset", "adapter returned 5",
        b"setup stderr".to_vec(), b"setup parser".to_vec()).unwrap();
    assert_eq!(scheduler.ledger().run_disposition(setup_run), Some(SampleDisposition::Failed));

    let (cell2, failed_run, failed_spec) = ready_scored(&mut scheduler, &content, expected, &mut generation);
    let workload = plan.workload(&cell2.workload).unwrap();
    generation += 1;
    let mut cache_backend = CacheFixture { generation, actions: Vec::new(), content: content.clone() };
    let cache = CacheController::default().prepare(&failed_run.to_hex(), CacheState::Cold,
        workload, expected, &mut cache_backend).unwrap();
    let faults = FaultScheduler::default();
    let mut fault_backend = FaultFixture::healthy();
    let active = faults.enter(&cell2, &failed_spec, &mut fault_backend).unwrap();
    scheduler.start(failed_run, 10, 100, &cache, &active).unwrap();
    let proof = faults.finish(&active, &mut fault_backend).unwrap();
    scheduler.fail(failed_run, &proof, "parser", "invalid sample",
        b"failure raw".to_vec(), b"failure parser".to_vec()).unwrap();

    let (cell3, excluded_run, excluded_spec) = ready_scored(&mut scheduler, &content, expected, &mut generation);
    let workload = plan.workload(&cell3.workload).unwrap();
    generation += 1;
    let mut cache_backend = CacheFixture { generation, actions: Vec::new(), content: content.clone() };
    let cache = CacheController::default().prepare(&excluded_run.to_hex(), CacheState::Cold,
        workload, expected, &mut cache_backend).unwrap();
    let mut fault_backend = FaultFixture::healthy();
    let active = faults.enter(&cell3, &excluded_spec, &mut fault_backend).unwrap();
    scheduler.start(excluded_run, 20, 100, &cache, &active).unwrap();
    let proof = faults.finish(&active, &mut fault_backend).unwrap();
    scheduler.exclude(excluded_run, &proof, "durability profile mismatch",
        b"excluded raw".to_vec(), b"excluded parser".to_vec()).unwrap();

    assert!(scheduler.ledger().events().iter().any(|event| matches!(event,
        LedgerEvent::SetupFailed { raw_sample, parser_input, .. }
        if raw_sample == b"setup stderr" && parser_input == b"setup parser")));
    assert!(scheduler.ledger().events().iter().any(|event| matches!(event,
        LedgerEvent::Failed { raw_sample, parser_input, .. }
        if raw_sample == b"failure raw" && parser_input == b"failure parser")));
    assert!(scheduler.ledger().events().iter().any(|event| matches!(event,
        LedgerEvent::Excluded { raw_sample, parser_input, .. }
        if raw_sample == b"excluded raw" && parser_input == b"excluded parser")));
    assert!(!matches!(scheduler.next().unwrap(), NextWork::Scored { run_id, .. }
        if [setup_run, failed_run, excluded_run].contains(&run_id)));
    drop(scheduler);
    let resumed = DurableScheduler::resume(&path, plan, 500).unwrap();
    assert_eq!(resumed.ledger().run_disposition(failed_run), Some(SampleDisposition::Failed));
    assert_eq!(resumed.ledger().run_disposition(excluded_run), Some(SampleDisposition::Excluded));
    drop(resumed);
    fs::remove_file(path).unwrap();
    let _ = cell;
}

fn next_ready(scheduler: &mut DurableScheduler) -> (harnessfs_benchmark_runner_core::Cell,
                                                      harnessfs_benchmark_runner_core::Digest,
                                                      harnessfs_benchmark_runner_core::RunSpec) {
    match scheduler.next().unwrap() {
        NextWork::Warmup(cell) => {
            let run_id = *scheduler.plan().schedule().first().unwrap();
            let run = scheduler.plan().run(run_id).unwrap().clone();
            (cell, run_id, run)
        }
        other => panic!("unexpected work: {other:?}"),
    }
}

fn ready_scored(
    scheduler: &mut DurableScheduler,
    content: &[u8],
    expected: harnessfs_benchmark_workloads::ContentDigest,
    generation: &mut u64,
) -> (harnessfs_benchmark_runner_core::Cell, harnessfs_benchmark_runner_core::Digest,
      harnessfs_benchmark_runner_core::RunSpec) {
    loop {
        match scheduler.next().unwrap() {
            NextWork::Warmup(cell) => {
                let workload = scheduler.plan().workload(&cell.workload).unwrap().clone();
                let output = workload.verify_output(content, expected).unwrap();
                *generation += 1;
                let mut backend = CacheFixture { generation: *generation, actions: Vec::new(), content: content.to_vec() };
                let state = if cell.cache_state == "cold" { CacheState::Cold } else { CacheState::Warm };
                let cache = CacheController::default().prepare(&format!("warmup-{}", cell.id().to_hex()),
                    state, &workload, expected, &mut backend).unwrap();
                scheduler.record_warmup(&cell, &output, &cache,
                    b"warmup raw".to_vec(), b"warmup parser".to_vec()).unwrap();
            }
            NextWork::Scored { run_id, run, cell } => return (cell, run_id, run),
            other => panic!("unexpected next work: {other:?}"),
        }
    }
}

fn fixture_plan() -> ExperimentPlan {
    let topologies = [("community-2-storage".into(), 2), ("community-3-storage".into(), 3)];
    let workloads = vec![("git-clone".into(), WorkloadClass::Real)];
    let cells = expand_cells("fixture", &topologies, &["fixture-system".into()], &workloads,
        &["cold".into()], &["healthy".into()], "layout", "stable").unwrap();
    let rules = PlanRules { micro_blocks: 7, real_repetitions: 10, fault_repetitions: 5,
        fault_identities_by_topology: [
            ("community-2-storage".into(), vec!["c2-storage-0".into(), "c2-storage-1".into()]),
            ("community-3-storage".into(), vec!["c3-storage-0".into(), "c3-storage-1".into(), "c3-storage-2".into()]),
        ].into_iter().collect(), seed: 7 };
    ExperimentPlan::from_protocol(build_plan(cells, &rules).unwrap(), vec![inventory()[0].clone()]).unwrap()
}

fn metrics() -> BTreeMap<String, i128> {
    REQUIRED_METRICS.iter().enumerate().map(|(index, name)| (name.to_string(), index as i128)).collect()
}

fn temp_path(label: &str) -> PathBuf {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    std::env::temp_dir().join(format!("hfs-{label}-{}-{nonce}.ledger", std::process::id()))
}

#[test]
fn batched_scheduler_ledger_handles_10000_plus_runs_under_500ms_with_at_most_2_create_fsyncs() {
    use std::time::Instant;
    let plan = ExperimentPlan::community().unwrap();
    assert_eq!(plan.schedule().len(), 26_040);

    let path = temp_path("batch-10k");
    let t_create = Instant::now();
    let mut scheduler = DurableScheduler::create(&path, plan.clone()).unwrap();
    let create_ms = t_create.elapsed().as_millis();
    assert!(
        scheduler.fsync_count() <= 2,
        "expected <= 2 fsyncs during DurableScheduler::create, got {}",
        scheduler.fsync_count()
    );
    assert!(
        create_ms < 500,
        "DurableScheduler::create took {create_ms} ms (must be < 500 ms)"
    );
    assert_eq!(scheduler.ledger().path(), path.as_path());

    // Batch-record 10,000 setup-failed runs in a single durable batch + verify O(R) cursor advancement
    let batch_events: Vec<LedgerEvent> = plan
        .schedule()
        .iter()
        .take(10_000)
        .map(|run_id| LedgerEvent::SetupFailed {
            run_id: run_id.to_hex(),
            stage: "precheck".into(),
            detail: "diagnostic".into(),
            raw_sample: b"r".to_vec(),
            parser_input: b"p".to_vec(),
        })
        .collect();

    let t_batch = Instant::now();
    scheduler.record_batch(batch_events).unwrap();
    let next_work = scheduler.next().unwrap();
    let batch_ms = t_batch.elapsed().as_millis();
    assert!(
        scheduler.fsync_count() <= 3,
        "expected <= 3 total fsyncs after create + 10k batch, got {}",
        scheduler.fsync_count()
    );
    assert!(
        batch_ms < 500,
        "10,000-run batch record + cursor advance took {batch_ms} ms (must be < 500 ms)"
    );
    assert!(matches!(next_work, NextWork::Warmup(_)));
    fs::remove_file(path).unwrap();
}
