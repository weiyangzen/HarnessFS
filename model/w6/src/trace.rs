//! Live C++ `hfsd` / Wave-6 NDJSON trace conformance verifier across all 12 invariants.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use crate::gf256::{evaluate_append_q_guard, AppendQRequest, AppendQVerdict};
use crate::json::{encode_compact, get_bool, get_str, get_u64, parse_json, JsonVal};
use crate::MODEL_W6_TRACE_SCHEMA_VERSION;

const MAX_TRACE_BYTES: usize = 16 * 1024 * 1024;
const W6_FULL_MASK: u64 = 0x0E3F;
const W6_RETIRED_MASK: u64 = 0x01C0;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TraceSummary { pub events_verified: u64, pub invariants_covered: BTreeSet<String> }

impl TraceSummary {
    pub fn to_json(&self) -> String {
        let mut obj = BTreeMap::new();
        obj.insert("status".into(), JsonVal::Str("PASS".into()));
        obj.insert("events_verified".into(), JsonVal::Uint(self.events_verified));
        obj.insert("invariants_covered_count".into(), JsonVal::Uint(self.invariants_covered.len() as u64));
        obj.insert("invariants_covered".into(), JsonVal::Arr(self.invariants_covered.iter().cloned().map(JsonVal::Str).collect()));
        encode_compact(&JsonVal::Obj(obj))
    }
}

#[derive(Default)]
struct TraceMachine {
    last_seq: u64, feature_mask: u64,
    raft_log: BTreeMap<(u64, u64), String>, cell_epoch: BTreeMap<u64, u64>, idem_table: BTreeMap<String, String>,
    obj_roots: BTreeMap<(String, u64), u8>, tombstoned: BTreeSet<(String, u64)>, mr_state: BTreeMap<String, (u64, u64)>,
    hfpt_phase: BTreeMap<String, u64>, range_epoch_owner: BTreeMap<(String, u64), u64>, range_max_epoch: BTreeMap<String, u64>,
    covered: BTreeSet<String>,
}

fn legal_hfpt_edge(from: u64, to: u64) -> bool {
    matches!((from, to), (0, 1) | (0, 8) | (1, 2) | (1, 8) | (2, 3) | (2, 8) | (3, 4) | (3, 8) | (4, 5) | (4, 8) | (5, 6) | (6, 7))
}

impl TraceMachine {
    fn apply(&mut self, ln: usize, obj: &BTreeMap<String, JsonVal>) -> Result<(), String> {
        if get_str(obj, "schema")? != MODEL_W6_TRACE_SCHEMA_VERSION { return Err(format!("line {ln}: unexpected trace schema")); }
        let seq = get_u64(obj, "seq")?;
        if seq <= self.last_seq { return Err(format!("line {ln}: non-monotonic seq {seq}")); }
        self.last_seq = seq;

        match get_str(obj, "event")? {
            "feature_activation" => {
                let m = get_u64(obj, "committed_mask")?;
                if (m & W6_RETIRED_MASK) != 0 || (m & !W6_FULL_MASK) != 0 || (m & self.feature_mask) != self.feature_mask {
                    return Err(format!("line {ln}: invalid/non-monotonic feature mask 0x{m:04x}"));
                }
                self.feature_mask = m;
            }
            "raft_commit" => {
                self.covered.insert("CanonicalSingleHistory".into());
                let (cell, q, v, ep, idx) = (get_u64(obj, "cell_id")?, get_u64(obj, "voter_quorum")?, get_u64(obj, "voters_total")?, get_u64(obj, "authority_epoch")?, get_u64(obj, "log_index")?);
                let (dig, idem) = (get_str(obj, "txn_digest")?, get_str(obj, "idem_key")?);
                if v == 0 || q * 2 <= v { return Err(format!("line {ln}: CanonicalSingleHistory non-majority quorum {q}/{v}")); }
                if self.cell_epoch.get(&cell).is_some_and(|&p| ep < p) { return Err(format!("line {ln}: CanonicalSingleHistory stale epoch {ep}")); }
                self.cell_epoch.insert(cell, ep);
                if self.raft_log.get(&(cell, idx)).is_some_and(|p| p != dig) { return Err(format!("line {ln}: CanonicalSingleHistory forked log_index {idx}")); }
                self.raft_log.insert((cell, idx), dig.into());
                if self.idem_table.get(idem).is_some_and(|p| p != dig) { return Err(format!("line {ln}: CanonicalSingleHistory divergent 5-key `{idem}`")); }
                self.idem_table.insert(idem.into(), dig.into());
            }
            "ref_batch_commit" => {
                self.covered.insert("AtomicRefSetPublication".into());
                let (req, app) = (get_u64(obj, "refs_requested")?, get_u64(obj, "refs_applied")?);
                let ok = get_bool(obj, "all_authorized")? && get_bool(obj, "all_cas_ok")? && get_str(obj, "policy_root")? == get_str(obj, "expected_policy_root")?;
                if (ok && app != req) || (!ok && app != 0) {
                    return Err(format!("line {ln}: AtomicRefSetPublication partial apply {app}/{req} (valid={ok})"));
                }
            }
            "object_publish" => {
                self.covered.insert("NoDanglingCommittedObject".into());
                self.covered.insert("NoTombstoneResurrection".into());
                let (oid, gen) = (get_str(obj, "object_id")?.to_string(), get_u64(obj, "generation")?);
                if self.tombstoned.contains(&(oid.clone(), gen)) {
                    return Err(format!("line {ln}: NoTombstoneResurrection publish on tombstoned ({oid}, gen={gen})"));
                }
                let (gr, rr) = (get_u64(obj, "receipts_collected")?, get_u64(obj, "receipts_required")?);
                if !get_bool(obj, "blob_staged")? || !get_bool(obj, "tree_staged")? || !get_bool(obj, "commit_staged")? || rr == 0 || gr != rr {
                    return Err(format!("line {ln}: NoDanglingCommittedObject incomplete closure/receipts {gr}/{rr}"));
                }
            }
            ev @ ("gc_root_attach" | "gc_root_detach") => {
                self.covered.insert("NoReachableObjectDeletion".into());
                self.covered.insert("NoTombstoneResurrection".into());
                let (oid, gen, slot) = (get_str(obj, "object_id")?.to_string(), get_u64(obj, "generation")?, get_u64(obj, "slot_d")?);
                if slot > 5 { return Err(format!("line {ln}: invalid D_0..D_5 slot {slot}")); }
                let bit = 1u8 << (slot as u8);
                if ev == "gc_root_attach" {
                    if self.tombstoned.contains(&(oid.clone(), gen)) { return Err(format!("line {ln}: NoTombstoneResurrection root attach ({oid},{gen})")); }
                    *self.obj_roots.entry((oid, gen)).or_insert(0) |= bit;
                } else { *self.obj_roots.entry((oid, gen)).or_insert(0) &= !bit; }
            }
            "gc_tombstone" | "gc_erase" => {
                self.covered.insert("NoReachableObjectDeletion".into());
                self.covered.insert("NoTombstoneResurrection".into());
                let (oid, gen) = (get_str(obj, "object_id")?.to_string(), get_u64(obj, "generation")?);
                let roots = *self.obj_roots.get(&(oid.clone(), gen)).unwrap_or(&0);
                if roots != 0 || !get_bool(obj, "dirty_reconciled")? {
                    return Err(format!("line {ln}: NoReachableObjectDeletion on ({oid},{gen}) roots={roots:06b}"));
                }
                self.tombstoned.insert((oid, gen));
            }
            "mr_update" => {
                self.covered.insert("NoApprovalReuseAcrossRevision".into());
                self.mr_state.insert(get_str(obj, "mr_id")?.into(), (get_u64(obj, "rev")?, get_u64(obj, "policy_epoch")?));
            }
            "mr_merge" => {
                self.covered.insert("NoApprovalReuseAcrossRevision".into());
                let (mr, rev, pol) = (get_str(obj, "mr_id")?, get_u64(obj, "rev")?, get_u64(obj, "policy_epoch")?);
                if self.mr_state.get(mr).is_some_and(|&(cr, cp)| cr != rev || cp != pol)
                    || get_u64(obj, "approval_rev")? != rev || get_u64(obj, "approval_policy_epoch")? != pol
                    || !get_bool(obj, "sig_alg_valid")? || get_u64(obj, "check_rev")? != rev || !get_bool(obj, "check_lease_valid")?
                { return Err(format!("line {ln}: NoApprovalReuseAcrossRevision stale approval/CI on `{mr}`")); }
            }
            "product_encode_check" => {
                self.covered.insert("CommutativeGF256ParityOfParities".into());
                if get_str(obj, "order_a_digest")? != get_str(obj, "order_b_digest")? {
                    return Err(format!("line {ln}: CommutativeGF256ParityOfParities digest mismatch"));
                }
            }
            "product_decode_cancel" => {
                self.covered.insert("ExactProductStoppingSetBound".into());
                if get_bool(obj, "cancelled")? && !get_bool(obj, "peeling_resolved")? && get_u64(obj, "residual_rank")? < get_u64(obj, "data_shards_d")? {
                    return Err(format!("line {ln}: ExactProductStoppingSetBound rank-deficient cancel"));
                }
            }
            "hfpt_transition" => {
                self.covered.insert("NoPrematureSourceDeletionDuringRestripe".into());
                let (plan, from, to, rdrs) = (get_str(obj, "plan_id")?.to_string(), get_u64(obj, "from_phase")?, get_u64(obj, "to_phase")?, get_u64(obj, "active_source_readers")?);
                if !legal_hfpt_edge(from, to) || self.hfpt_phase.get(&plan).is_some_and(|&p| p != from)
                    || (to == 5 && !get_bool(obj, "target_verified")?)
                    || (get_bool(obj, "source_retired")? && (to != 7 || rdrs > 0))
                { return Err(format!("line {ln}: NoPrematureSourceDeletionDuringRestripe invalid transition {from}->{to}")); }
                self.hfpt_phase.insert(plan, to);
            }
            "append_q_eval" => {
                self.covered.insert("StrictAppendQCompatibilityGuard".into());
                let req = AppendQRequest {
                    is_drop_q: get_bool(obj, "is_drop_q")?, target_axis: get_u64(obj, "target_axis")? as u8,
                    src_p: [get_u64(obj, "src_p0")? as u8, get_u64(obj, "src_p1")? as u8], live_logical_shards: get_u64(obj, "live_shards")? as u8,
                    merkle_verified: get_bool(obj, "merkle_ok")?, available_budget_shards: get_u64(obj, "budget_shards")? as u8,
                    domain_valid: get_bool(obj, "domain_ok")?, fresh_receipts_and_gen: get_bool(obj, "fresh_receipts")?,
                };
                if get_bool(obj, "admitted")? != matches!(evaluate_append_q_guard(req, false), AppendQVerdict::Admitted { .. }) {
                    return Err(format!("line {ln}: StrictAppendQCompatibilityGuard mismatch"));
                }
            }
            "range_owner_write" | "cell_move_commit" => {
                self.covered.insert("SingleCanonicalNamespaceRangeOwner".into());
                let (range, cell, ep) = (get_str(obj, "range_id")?.to_string(), get_u64(obj, "cell_id")?, get_u64(obj, "directory_epoch")?);
                if self.range_max_epoch.get(&range).is_some_and(|&m| ep < m)
                    || self.range_epoch_owner.get(&(range.clone(), ep)).is_some_and(|&o| o != cell)
                { return Err(format!("line {ln}: SingleCanonicalNamespaceRangeOwner split-brain/stale epoch on `{range}`")); }
                self.range_epoch_owner.insert((range.clone(), ep), cell);
                self.range_max_epoch.insert(range, ep);
            }
            "durability_sla_admit" => {
                self.covered.insert("NoHotDurabilitySlaOverclaim".into());
                if get_bool(obj, "admitted")? {
                    let (fc, fh, fm) = (get_u64(obj, "f_cold")?, get_u64(obj, "f_hot")?, get_u64(obj, "f_meta")?);
                    let honest = if get_bool(obj, "has_unflushed_hot")? && !get_bool(obj, "split_hot_cold")? { fc.min(fm).min(fh) } else { fc.min(fm) };
                    if !get_bool(obj, "domain_valid")? || get_u64(obj, "advertised_f_any")? != fc
                        || get_u64(obj, "advertised_e2e_f")? > honest || get_u64(obj, "required_f")? > honest
                    { return Err(format!("line {ln}: NoHotDurabilitySlaOverclaim exceeded honest_e2e={honest}")); }
                }
            }
            other => return Err(format!("line {ln}: unknown trace event `{other}`")),
        }
        Ok(())
    }
}

pub fn verify_trace_reader<R: Read>(reader: R) -> Result<TraceSummary, String> {
    let mut raw = String::new();
    reader.take((MAX_TRACE_BYTES as u64) + 1).read_to_string(&mut raw).map_err(|e| format!("read: {e}"))?;
    if raw.len() > MAX_TRACE_BYTES { return Err("trace exceeds 16 MiB bound".into()); }
    let (mut machine, mut events) = (TraceMachine::default(), 0u64);
    for (idx, line) in BufReader::new(raw.as_bytes()).lines().enumerate() {
        let l = line.map_err(|e| format!("line {}: {e}", idx + 1))?;
        let t = l.trim();
        if t.is_empty() { continue; }
        let val = parse_json(t).map_err(|e| format!("line {}: {e}", idx + 1))?;
        machine.apply(idx + 1, val.as_obj()?)?;
        events += 1;
    }
    if events == 0 { return Err("empty Wave-6 trace".into()); }
    Ok(TraceSummary { events_verified: events, invariants_covered: machine.covered })
}

pub fn verify_trace_file(path: &Path) -> Result<TraceSummary, String> {
    verify_trace_reader(File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?)
}
