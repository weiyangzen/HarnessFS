#![forbid(unsafe_code)]

use std::path::Path;

use harnessfs_model_publication::{ControlAuthority, ModelError, PublicationConfig, PublicationModel};
use harnessfs_model_replay::ndjson::{replay_ndjson_file, TraceSummary};

pub fn verify_live_trace(path: &Path) -> Result<TraceSummary, String> {
    let summary = replay_ndjson_file(path).map_err(|e| format!("model/replay rejected trace: {e}"))?;
    if !summary.passed {
        return Err("trace replay summary reported passed=false".to_string());
    }
    if summary.wal_events == 0 || summary.publication_events == 0 || summary.rejections_verified == 0 {
        return Err(format!(
            "trace missing real publication/wal/rejection coverage: wal={} pub={} rej={}",
            summary.wal_events, summary.publication_events, summary.rejections_verified
        ));
    }
    Ok(summary)
}

/// Validates all 6 authoritative publication cutpoints and negative fencing/pinning
/// invariants against the canonical `harnessfs-model-publication` state machine.
pub fn verify_model_publication_cutpoints() -> Result<usize, String> {
    let cfg = PublicationConfig { cluster_epoch: 1, term: 1, cleanup_grace_sequences: 1 };
    let mut m = PublicationModel::new(cfg).map_err(|e| format!("init: {e}"))?;
    let mut verified = 0usize;

    let auth = m.acquire_write(9).map_err(|e| format!("acquire_write: {e}"))?;
    let ctrl = ControlAuthority { cluster_epoch: 1, term: 1 };

    // Cutpoint 1 & 2: staged without receipts -> must reject IncompleteProtection
    let st1 = m.stage(9, vec![0xAA; 32], vec![31, 32]).map_err(|e| format!("stage1: {e}"))?.id;
    match m.publish(st1, 0, auth) {
        Err(ModelError::IncompleteProtection { .. }) => verified += 1,
        other => return Err(format!("expected IncompleteProtection (0 receipts), got {other:?}")),
    }

    // Cutpoint 3: first receipt durable -> still IncompleteProtection
    m.record_receipt(st1, 31).map_err(|e| format!("receipt 31: {e}"))?;
    match m.publish(st1, 0, auth) {
        Err(ModelError::IncompleteProtection { .. }) => verified += 1,
        other => return Err(format!("expected IncompleteProtection (1/2 receipts), got {other:?}")),
    }

    // Cutpoint 4: all receipts durable -> publish gen 1 succeeds
    m.record_receipt(st1, 32).map_err(|e| format!("receipt 32: {e}"))?;
    m.publish(st1, 0, auth).map_err(|e| format!("publish gen 1: {e}"))?;
    verified += 1;

    // Cutpoint 5: open pin holds gen 1 while gen 2 publishes; pinned delete-intent must reject
    let pin = m.open(9).map_err(|e| format!("open pin: {e}"))?.id;
    let st2 = m.stage(9, vec![0xBB; 32], vec![31, 32]).map_err(|e| format!("stage2: {e}"))?.id;
    m.record_receipt(st2, 31).map_err(|e| format!("r2 31: {e}"))?;
    m.record_receipt(st2, 32).map_err(|e| format!("r2 32: {e}"))?;
    m.publish(st2, 1, auth).map_err(|e| format!("publish gen 2: {e}"))?;
    let tomb = m.tombstone(9, 1, ctrl).map_err(|e| format!("tombstone: {e}"))?;
    m.advance_sequence(tomb.not_before_sequence, ctrl).map_err(|e| format!("advance: {e}"))?;
    match m.commit_delete_intent(9, 1, tomb.tombstone_sequence, ctrl) {
        Err(ModelError::GenerationPinned { .. }) => verified += 1,
        other => return Err(format!("expected GenerationPinned, got {other:?}")),
    }

    // Cutpoint 6: release pin -> delete intent commits; leader election fences stale term
    m.close(pin).map_err(|e| format!("close pin: {e}"))?;
    let intent = m.commit_delete_intent(9, 1, tomb.tombstone_sequence, ctrl).map_err(|e| format!("intent: {e}"))?;
    m.apply_delete_intent(intent.id, ctrl).map_err(|e| format!("apply intent: {e}"))?;
    verified += 1;

    m.elect(2).map_err(|e| format!("elect term 2: {e}"))?;
    let st3 = m.stage(9, vec![0xCC; 32], vec![31, 32]).map_err(|e| format!("stage3: {e}"))?.id;
    m.record_receipt(st3, 31).map_err(|e| format!("r3 31: {e}"))?;
    m.record_receipt(st3, 32).map_err(|e| format!("r3 32: {e}"))?;
    match m.publish(st3, 2, auth) {
        Err(ModelError::StaleTerm { .. }) => verified += 1,
        other => return Err(format!("expected StaleTerm after election, got {other:?}")),
    }
    Ok(verified)
}

pub fn main_entry<I, S>(args: I) -> Result<(), String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let items: Vec<String> = args.into_iter().skip(1).map(|s| s.as_ref().to_string()).collect();
    if items.is_empty() {
        let count = verify_model_publication_cutpoints()?;
        println!("validated {count} authoritative model/publication crash-fencing cutpoints");
        return Ok(());
    }
    if items.len() == 2 && items[0] == "--trace" {
        let summary = verify_live_trace(Path::new(&items[1]))?;
        println!(
            "validated live C++ publication trace: {} events (wal={}, pub={}, rejections={})",
            summary.events_total, summary.wal_events, summary.publication_events, summary.rejections_verified
        );
        return Ok(());
    }
    Err("usage: publication-crash-matrix [--trace PATH]".to_string())
}
