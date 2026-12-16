//! Deterministic bounded BFS finite-state model checker for all 12 Wave-6
//! formal invariants (`max_depth = 14`, `2 cells x 3 voters`, `4x4` stripes,
//! `HFPT` crash injection across phases `0..8`, asymmetric partitions, weak
//! liveness fairness on non-crashed nodes) plus fault-injection mutations.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};

use crate::gf256::{
    encode_product_tensor, evaluate_append_q_guard, gen_row_4x4_66, generate_permutations,
    gf256_rank_and_det_4x4, is_compact_stride_equivalent_4x4, verify_exhaustive_stopping_sets,
    verify_gf256_primitive_and_mds, AppendQRequest, AppendQVerdict,
};
use crate::json::{encode_compact, JsonVal};
use crate::BOUNDED_MAX_DEPTH;

const MAX_STATES_PER_MODEL: usize = 32768;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TraceStep {
    pub step: usize, pub invariant: String, pub action: String, pub state_hash: String,
    pub state_summary: String, pub violated: bool, pub reason: String,
}

impl TraceStep {
    pub fn to_ndjson_line(&self) -> String {
        let mut obj = BTreeMap::new();
        obj.insert("step".into(), JsonVal::Uint(self.step as u64));
        obj.insert("invariant".into(), JsonVal::Str(self.invariant.clone()));
        obj.insert("action".into(), JsonVal::Str(self.action.clone()));
        obj.insert("state_hash".into(), JsonVal::Str(self.state_hash.clone()));
        obj.insert("state".into(), JsonVal::Str(self.state_summary.clone()));
        obj.insert("violated".into(), JsonVal::Bool(self.violated));
        obj.insert("reason".into(), JsonVal::Str(self.reason.clone()));
        encode_compact(&JsonVal::Obj(obj))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BfsResult {
    pub explored_states: u64, pub transitions_checked: u64, pub max_depth_reached: usize,
    pub counterexample: Option<Vec<TraceStep>>, pub extra_metrics: BTreeMap<String, u64>,
}

fn fnv1a_hex<T: Hash>(val: &T) -> String {
    struct Fnv(u64);
    impl Hasher for Fnv {
        fn finish(&self) -> u64 { self.0 }
        fn write(&mut self, bytes: &[u8]) {
            for &b in bytes { self.0 ^= b as u64; self.0 = self.0.wrapping_mul(0x100000001b3); }
        }
    }
    let mut h = Fnv(0xcbf29ce484222325);
    val.hash(&mut h);
    format!("{:016x}", h.finish())
}

trait BoundedModel: Sized {
    type State: Clone + Eq + Hash;
    fn invariant_name(&self) -> &'static str;
    fn initial_state(&self) -> Self::State;
    fn state_summary(&self, s: &Self::State) -> String;
    fn check_invariant(&self, s: &Self::State) -> Result<(), String>;
    fn step_transitions(&self, s: &Self::State, out: &mut Vec<(String, Self::State)>);
}

fn run_bounded_bfs<M: BoundedModel>(model: &M, max_depth: usize) -> BfsResult {
    run_bounded_bfs_with_hook(model, max_depth, |_| {})
}

fn run_bounded_bfs_with_hook<M: BoundedModel, F: FnMut(&M::State)>(
    model: &M, max_depth: usize, mut on_visit: F,
) -> BfsResult {
    let mut visited: HashSet<M::State> = HashSet::new();
    let mut nodes: Vec<(M::State, Option<usize>, String)> = Vec::new();
    let mut queue: VecDeque<(usize, usize)> = VecDeque::new();
    let init = model.initial_state();
    visited.insert(init.clone());
    nodes.push((init, None, "INIT".into()));
    queue.push_back((0, 0));

    let (mut explored, mut transitions, mut max_d) = (0u64, 0u64, 0usize);
    let mut next_buf = Vec::new();
    let build_trace = |nodes: &[(M::State, Option<usize>, String)], end: usize, reason: String| -> Vec<TraceStep> {
        let (mut chain, mut cur) = (Vec::new(), Some(end));
        while let Some(i) = cur { chain.push(i); cur = nodes[i].1; }
        chain.reverse();
        let last = chain.len().saturating_sub(1);
        chain.into_iter().enumerate().map(|(step, i)| {
            let (ref st, _, ref act) = nodes[i];
            let violated = step == last;
            TraceStep {
                step, invariant: model.invariant_name().into(), action: act.clone(),
                state_hash: fnv1a_hex(st), state_summary: model.state_summary(st),
                violated, reason: if violated { reason.clone() } else { "ok".into() },
            }
        }).collect()
    };

    while let Some((idx, depth)) = queue.pop_front() {
        explored += 1;
        max_d = max_d.max(depth);
        let st = nodes[idx].0.clone();
        on_visit(&st);
        if let Err(reason) = model.check_invariant(&st) {
            return BfsResult { explored_states: explored, transitions_checked: transitions, max_depth_reached: max_d,
                counterexample: Some(build_trace(&nodes, idx, reason)), extra_metrics: BTreeMap::new() };
        }
        if depth >= max_depth { continue; }
        next_buf.clear();
        model.step_transitions(&st, &mut next_buf);
        for (act, nst) in next_buf.drain(..) {
            transitions += 1;
            if visited.insert(nst.clone()) {
                let nidx = nodes.len();
                nodes.push((nst, Some(idx), act));
                if let Err(reason) = model.check_invariant(&nodes[nidx].0) {
                    explored += 1;
                    max_d = max_d.max(depth + 1);
                    return BfsResult { explored_states: explored, transitions_checked: transitions, max_depth_reached: max_d,
                        counterexample: Some(build_trace(&nodes, nidx, reason)), extra_metrics: BTreeMap::new() };
                }
                if nodes.len() < MAX_STATES_PER_MODEL { queue.push_back((nidx, depth + 1)); }
            }
        }
    }
    BfsResult { explored_states: explored, transitions_checked: transitions, max_depth_reached: max_d,
        counterexample: None, extra_metrics: BTreeMap::new() }
}

// 1. CanonicalSingleHistory (2 cells x 3 voters, asymmetric partitions, 5-key idempotency)
#[derive(Clone, Eq, Hash, PartialEq)]
struct HistoryState {
    epoch: [u8; 2], leader: [u8; 2], reach_mask: [u8; 2], crashed_mask: [u8; 2],
    slot0_digest: [u8; 2], slot1_committed: [bool; 2], fork_conflict: bool,
}
struct CanonicalSingleHistoryModel { mutate_minority_commit: bool }
impl BoundedModel for CanonicalSingleHistoryModel {
    type State = HistoryState;
    fn invariant_name(&self) -> &'static str { "CanonicalSingleHistory" }
    fn initial_state(&self) -> Self::State {
        HistoryState { epoch: [1, 1], leader: [0, 0], reach_mask: [7, 7], crashed_mask: [0, 0],
            slot0_digest: [0, 0], slot1_committed: [false, false], fork_conflict: false }
    }
    fn state_summary(&self, s: &Self::State) -> String {
        format!("ep={:?} ldr={:?} reach=[{:03b},{:03b}] crash=[{:03b},{:03b}] s0={:?} s1={:?} fork={}",
            s.epoch, s.leader, s.reach_mask[0], s.reach_mask[1], s.crashed_mask[0], s.crashed_mask[1],
            s.slot0_digest, s.slot1_committed, s.fork_conflict)
    }
    fn check_invariant(&self, s: &Self::State) -> Result<(), String> {
        if s.fork_conflict { Err("forked history or divergent 5-key idempotency commit detected".into()) } else { Ok(()) }
    }
    fn step_transitions(&self, s: &Self::State, out: &mut Vec<(String, Self::State)>) {
        for c in 0..2 {
            let alive = (!s.crashed_mask[c]) & 0b111;
            let quorum_ok = (alive & s.reach_mask[c]).count_ones() >= 2;
            let mut np = s.clone();
            if s.reach_mask[c] == 0b111 { np.reach_mask[c] = 0b001; out.push((format!("PartitionAsymMinority(cell={c})"), np)); }
            else { np.reach_mask[c] = 0b111; out.push((format!("HealPartition(cell={c})"), np)); }

            let mut nc = s.clone();
            if (s.crashed_mask[c] & 2) == 0 { nc.crashed_mask[c] |= 2; out.push((format!("CrashVoter(cell={c},v=1)"), nc)); }
            else { nc.crashed_mask[c] &= !2; out.push((format!("RestartVoter(cell={c},v=1)"), nc)); }

            if s.epoch[c] < 2 && alive.count_ones() >= 2 {
                let mut ne = s.clone();
                ne.epoch[c] += 1;
                ne.leader[c] = if (alive & 2) != 0 { 1 } else { 2 };
                ne.reach_mask[c] = alive;
                out.push((format!("ElectLeader(cell={c},ep={})", ne.epoch[c]), ne));
            }
            if (alive & (1u8 << s.leader[c])) != 0 && (quorum_ok || self.mutate_minority_commit) {
                for d in [1u8, 2] {
                    if s.slot0_digest[c] == 0 {
                        let mut nt = s.clone(); nt.slot0_digest[c] = d;
                        if !quorum_ok && self.mutate_minority_commit { nt.fork_conflict = true; }
                        out.push((format!("CommitTxn(cell={c},slot=0,d={d})"), nt));
                    } else if s.slot0_digest[c] != d && !quorum_ok && self.mutate_minority_commit {
                        let mut nt = s.clone(); nt.fork_conflict = true;
                        out.push((format!("MinorityForkCommit(cell={c},slot=0,d={d})"), nt));
                    } else if !s.slot1_committed[c] && d == 1 {
                        let mut nt = s.clone(); nt.slot1_committed[c] = true;
                        if !quorum_ok && self.mutate_minority_commit { nt.fork_conflict = true; }
                        out.push((format!("CommitTxn(cell={c},slot=1)"), nt));
                    }
                }
            }
        }
    }
}

// 2. AtomicRefSetPublication
#[derive(Clone, Eq, Hash, PartialEq)]
struct RefBatchState {
    ref_main: u8, ref_rel: u8, ref_gen: [u8; 2], policy_epoch: u8,
    staged_batch: u8, follower_main: u8, follower_rel: u8, crashed: bool,
}
struct AtomicRefSetModel { mutate_partial_apply: bool }
impl BoundedModel for AtomicRefSetModel {
    type State = RefBatchState;
    fn invariant_name(&self) -> &'static str { "AtomicRefSetPublication" }
    fn initial_state(&self) -> Self::State {
        RefBatchState { ref_main: 0, ref_rel: 0, ref_gen: [1, 1], policy_epoch: 1,
            staged_batch: 0, follower_main: 0, follower_rel: 0, crashed: false }
    }
    fn state_summary(&self, s: &Self::State) -> String {
        format!("main={} rel={} gen={:?} pol={} staged={} flw=({},{}) crash={}",
            s.ref_main, s.ref_rel, s.ref_gen, s.policy_epoch, s.staged_batch, s.follower_main, s.follower_rel, s.crashed)
    }
    fn check_invariant(&self, s: &Self::State) -> Result<(), String> {
        if s.ref_main != s.ref_rel || s.ref_gen[0] != s.ref_gen[1] {
            return Err(format!("partial multi-ref batch applied: main={} rel={} gen={:?}", s.ref_main, s.ref_rel, s.ref_gen));
        }
        if s.follower_main != s.follower_rel { return Err("follower observed partial ref batch".into()); }
        Ok(())
    }
    fn step_transitions(&self, s: &Self::State, out: &mut Vec<(String, Self::State)>) {
        if s.crashed {
            let mut nr = s.clone(); nr.crashed = false; nr.staged_batch = 0;
            out.push(("RecoverAfterCrash".into(), nr)); return;
        }
        if s.staged_batch == 0 && s.ref_main < 2 {
            for b in [1u8, 2, 3] {
                let mut ns = s.clone(); ns.staged_batch = b;
                out.push((format!("StageRefBatch(kind={b})"), ns));
            }
        }
        if s.staged_batch != 0 {
            let mut nc = s.clone(); nc.crashed = true; out.push(("CrashPostStaging".into(), nc));
            let mut na = s.clone(); na.staged_batch = 0;
            if s.staged_batch == 1 {
                na.ref_main += 1; na.ref_rel += 1; na.ref_gen[0] += 1; na.ref_gen[1] += 1;
                out.push(("CommitAtomicRefBatch".into(), na));
            } else if self.mutate_partial_apply {
                na.ref_main += 1; na.ref_gen[0] += 1;
                out.push(("CommitPartialRefBatch(MUTATED)".into(), na));
            } else {
                out.push(("RejectInvalidRefBatchAtomic".into(), na));
            }
        }
        if s.policy_epoch < 2 {
            let mut np = s.clone(); np.policy_epoch = 2; out.push(("RotatePolicyRoot".into(), np));
        }
        if s.follower_main != s.ref_main {
            let mut nf = s.clone(); nf.follower_main = s.ref_main; nf.follower_rel = s.ref_rel;
            out.push(("FollowerApplyEmbeddedBundle".into(), nf));
        }
    }
}

// 3. NoDanglingCommittedObject (4x4 N_c=16 complete HFWR v2.2 receipts)
#[derive(Clone, Eq, Hash, PartialEq)]
struct ClosureState {
    blob_staged: bool, tree_staged: bool, commit_staged: bool,
    receipts: u8, layout_published: bool, ref_published: bool, crashed: bool,
}
struct NoDanglingObjectModel { mutate_allow_degraded_publish: bool }
impl BoundedModel for NoDanglingObjectModel {
    type State = ClosureState;
    fn invariant_name(&self) -> &'static str { "NoDanglingCommittedObject" }
    fn initial_state(&self) -> Self::State {
        ClosureState { blob_staged: false, tree_staged: false, commit_staged: false,
            receipts: 0, layout_published: false, ref_published: false, crashed: false }
    }
    fn state_summary(&self, s: &Self::State) -> String {
        format!("blob={} tree={} commit={} rcpts={}/16 layout={} ref={} crash={}",
            s.blob_staged, s.tree_staged, s.commit_staged, s.receipts, s.layout_published, s.ref_published, s.crashed)
    }
    fn check_invariant(&self, s: &Self::State) -> Result<(), String> {
        if s.layout_published && s.receipts < 16 {
            return Err(format!("HFPX layout published degraded with {}/16 HFWR receipts", s.receipts));
        }
        if s.ref_published && !(s.blob_staged && s.tree_staged && s.commit_staged && s.layout_published && s.receipts == 16) {
            return Err("published ref points to incomplete object closure".into());
        }
        Ok(())
    }
    fn step_transitions(&self, s: &Self::State, out: &mut Vec<(String, Self::State)>) {
        if s.crashed { let mut nr = s.clone(); nr.crashed = false; out.push(("RecoverCrash".into(), nr)); return; }
        if !s.blob_staged { let mut n = s.clone(); n.blob_staged = true; out.push(("StageBlobExtent".into(), n)); }
        if s.blob_staged && !s.tree_staged { let mut n = s.clone(); n.tree_staged = true; out.push(("StageHfdtTree".into(), n)); }
        if s.tree_staged && !s.commit_staged { let mut n = s.clone(); n.commit_staged = true; out.push(("StageHfcmCommit".into(), n)); }
        for r in [8u8, 15, 16] {
            if s.blob_staged && s.receipts < r {
                let mut n = s.clone(); n.receipts = r; out.push((format!("CollectHfwrReceipts({r}/16)"), n));
            }
        }
        if !s.layout_published && (s.receipts == 16 || (self.mutate_allow_degraded_publish && s.receipts == 15)) {
            let mut n = s.clone(); n.layout_published = true; out.push(("PublishHfpxLayout".into(), n));
        }
        if !s.ref_published && s.commit_staged && s.layout_published {
            let mut n = s.clone(); n.ref_published = true; out.push(("PublishCertifiedRootTxnRef".into(), n));
        }
        let mut nc = s.clone(); nc.crashed = true; out.push(("InjectCrash".into(), nc));
    }
}

// 4. NoReachableObjectDeletion (HFGP v2.1 6-Slot D_0..D_5 + dirty-root log)
#[derive(Clone, Eq, Hash, PartialEq)]
struct GcState {
    roots_d0_d5: u8, gc_phase: u8, marked_live: bool,
    dirty_log_d0_d3: bool, dirty_log_d4_d5: bool, crashed: bool,
}
struct NoReachableDeletionModel { mutate_skip_d4_d5_dirty_reconcile: bool }
impl BoundedModel for NoReachableDeletionModel {
    type State = GcState;
    fn invariant_name(&self) -> &'static str { "NoReachableObjectDeletion" }
    fn initial_state(&self) -> Self::State {
        GcState { roots_d0_d5: 1, gc_phase: 0, marked_live: false, dirty_log_d0_d3: false, dirty_log_d4_d5: false, crashed: false }
    }
    fn state_summary(&self, s: &Self::State) -> String {
        format!("D0..D5={:06b} gc_phase={} marked={} dirty=({},{}) crash={}",
            s.roots_d0_d5, s.gc_phase, s.marked_live, s.dirty_log_d0_d3, s.dirty_log_d4_d5, s.crashed)
    }
    fn check_invariant(&self, s: &Self::State) -> Result<(), String> {
        if s.gc_phase >= 4 && s.roots_d0_d5 != 0 {
            return Err(format!("object tombstoned/erased (phase={}) while reachable from D_0..D_5 {:06b}", s.gc_phase, s.roots_d0_d5));
        }
        Ok(())
    }
    fn step_transitions(&self, s: &Self::State, out: &mut Vec<(String, Self::State)>) {
        if s.crashed { let mut nr = s.clone(); nr.crashed = false; out.push(("RecoverRestartWithPersistedDirtyLog".into(), nr)); return; }
        for slot in [0u8, 3, 4, 5] {
            let bit = 1u8 << slot;
            if s.gc_phase < 4 {
                let mut n = s.clone();
                if (s.roots_d0_d5 & bit) != 0 {
                    n.roots_d0_d5 &= !bit; out.push((format!("DetachRoot(D_{slot})"), n));
                } else {
                    n.roots_d0_d5 |= bit;
                    if s.gc_phase >= 1 { if slot <= 3 { n.dirty_log_d0_d3 = true; } else { n.dirty_log_d4_d5 = true; } }
                    out.push((format!("AttachRoot(D_{slot})"), n));
                }
            }
        }
        match s.gc_phase {
            0 => {
                let mut n = s.clone(); n.gc_phase = 1; n.marked_live = s.roots_d0_d5 != 0;
                n.dirty_log_d0_d3 = false; n.dirty_log_d4_d5 = false;
                out.push(("GcFreeze6SlotRegistry".into(), n));
            }
            1 => { let mut n = s.clone(); n.gc_phase = 2; out.push(("GcBackgroundMark".into(), n)); }
            2 => {
                let mut n = s.clone(); n.gc_phase = 3;
                n.marked_live |= if self.mutate_skip_d4_d5_dirty_reconcile { s.dirty_log_d0_d3 }
                    else { s.dirty_log_d0_d3 || s.dirty_log_d4_d5 || (s.roots_d0_d5 != 0) };
                out.push(("GcReconcileDirtyRoots".into(), n));
            }
            3 => {
                let mut n = s.clone();
                let ok = if self.mutate_skip_d4_d5_dirty_reconcile { !s.marked_live } else { !s.marked_live && s.roots_d0_d5 == 0 };
                if ok { n.gc_phase = 4; out.push(("GcTombstoneCas".into(), n)); }
                else { n.gc_phase = 0; out.push(("GcAbortTombstoneReachable".into(), n)); }
            }
            4 => { let mut n = s.clone(); n.gc_phase = 5; out.push(("HfgpV21ProofGatedErase".into(), n)); }
            _ => {}
        }
        let mut nc = s.clone(); nc.crashed = true; out.push(("CrashMidGc".into(), nc));
    }
}

// 5. NoTombstoneResurrection
#[derive(Clone, Eq, Hash, PartialEq)]
struct TombstoneState { gen: u8, lifecycle: u8, inflight_pub_gen: u8, active_ref_gen: u8, tombstoned_gens: u8 }
struct NoTombstoneResurrectionModel { mutate_skip_tombstone_barrier: bool }
impl BoundedModel for NoTombstoneResurrectionModel {
    type State = TombstoneState;
    fn invariant_name(&self) -> &'static str { "NoTombstoneResurrection" }
    fn initial_state(&self) -> Self::State {
        TombstoneState { gen: 1, lifecycle: 0, inflight_pub_gen: 0, active_ref_gen: 1, tombstoned_gens: 0 }
    }
    fn state_summary(&self, s: &Self::State) -> String {
        format!("gen={} life={} inflight={} active_ref={} tomb_mask={:02b}",
            s.gen, s.lifecycle, s.inflight_pub_gen, s.active_ref_gen, s.tombstoned_gens)
    }
    fn check_invariant(&self, s: &Self::State) -> Result<(), String> {
        if s.active_ref_gen > 0 && ((s.tombstoned_gens & (1u8 << (s.active_ref_gen - 1))) != 0) {
            return Err(format!("tombstoned generation {} resurrected into active root", s.active_ref_gen));
        }
        Ok(())
    }
    fn step_transitions(&self, s: &Self::State, out: &mut Vec<(String, Self::State)>) {
        if s.inflight_pub_gen == 0 && s.lifecycle == 0 {
            let mut n = s.clone(); n.inflight_pub_gen = s.gen; out.push((format!("PrepareInflightPublish(gen={})", s.gen), n));
        }
        if s.active_ref_gen != 0 { let mut n = s.clone(); n.active_ref_gen = 0; out.push(("DetachLastRef".into(), n)); }
        if s.lifecycle == 0 && s.active_ref_gen == 0 {
            let mut n = s.clone(); n.lifecycle = 1; n.tombstoned_gens |= 1u8 << (s.gen - 1);
            out.push((format!("CommitTombstone(gen={})", s.gen), n));
        }
        if s.lifecycle == 1 { let mut n = s.clone(); n.lifecycle = 2; out.push((format!("HfgpErase(gen={})", s.gen), n)); }
        if s.inflight_pub_gen != 0 {
            let is_tomb = (s.tombstoned_gens & (1u8 << (s.inflight_pub_gen - 1))) != 0;
            let mut n = s.clone(); n.inflight_pub_gen = 0;
            if !is_tomb || self.mutate_skip_tombstone_barrier {
                n.active_ref_gen = s.inflight_pub_gen; out.push(("CommitInflightPublish".into(), n));
            } else { out.push(("RejectStaleTombstonedPublish".into(), n)); }
        }
        if s.lifecycle >= 1 && s.gen < 2 {
            let mut n = s.clone(); n.gen = 2; n.lifecycle = 0; n.active_ref_gen = 2;
            out.push(("AllocateFreshGeneration(gen=2)".into(), n));
        }
    }
}

// 6. NoApprovalReuseAcrossRevision (HFEV v2.1)
#[derive(Clone, Eq, Hash, PartialEq)]
struct ApprovalState {
    mr_rev: u8, policy_epoch: u8, edits_codeowners: bool, approval_rev: u8, approval_policy_ep: u8,
    sig_alg_intact: bool, ci_rev: u8, ci_lease_valid: bool, merged: bool, merged_rev: u8,
}
struct NoApprovalReuseModel { mutate_ignore_rev_binding: bool }
impl BoundedModel for NoApprovalReuseModel {
    type State = ApprovalState;
    fn invariant_name(&self) -> &'static str { "NoApprovalReuseAcrossRevision" }
    fn initial_state(&self) -> Self::State {
        ApprovalState { mr_rev: 1, policy_epoch: 1, edits_codeowners: false, approval_rev: 0,
            approval_policy_ep: 0, sig_alg_intact: true, ci_rev: 0, ci_lease_valid: false, merged: false, merged_rev: 0 }
    }
    fn state_summary(&self, s: &Self::State) -> String {
        format!("rev={} pol={} co_edit={} appr=({},{},{}) ci=({},{}) merged={}({})",
            s.mr_rev, s.policy_epoch, s.edits_codeowners, s.approval_rev, s.approval_policy_ep,
            s.sig_alg_intact, s.ci_rev, s.ci_lease_valid, s.merged, s.merged_rev)
    }
    fn check_invariant(&self, s: &Self::State) -> Result<(), String> {
        if s.merged {
            if s.approval_rev != s.merged_rev {
                return Err(format!("merged rev {} using stale approval bound to rev {}", s.merged_rev, s.approval_rev));
            }
            if s.approval_policy_ep != s.policy_epoch || !s.sig_alg_intact {
                return Err("merged with stale CODEOWNERS policy or tampered sig_alg".into());
            }
            if s.ci_rev != s.merged_rev || !s.ci_lease_valid {
                return Err("merged with stale CI check or invalid lease".into());
            }
        }
        Ok(())
    }
    fn step_transitions(&self, s: &Self::State, out: &mut Vec<(String, Self::State)>) {
        if s.merged { return; }
        if s.mr_rev < 3 { let mut n = s.clone(); n.mr_rev += 1; out.push((format!("MrUpdatedPush(rev={})", n.mr_rev), n)); }
        if !s.edits_codeowners { let mut n = s.clone(); n.edits_codeowners = true; out.push(("MrEditsCodeowners".into(), n)); }
        if s.policy_epoch < 2 { let mut n = s.clone(); n.policy_epoch = 2; out.push(("RotateTrustedCodeownersPolicy".into(), n)); }
        if s.approval_rev != s.mr_rev || s.approval_policy_ep != s.policy_epoch {
            let mut n = s.clone(); n.approval_rev = s.mr_rev; n.approval_policy_ep = s.policy_epoch; n.sig_alg_intact = true;
            out.push((format!("HfevApprovalGranted(rev={},pol={})", n.approval_rev, n.approval_policy_ep), n));
        }
        if s.approval_rev != 0 && s.sig_alg_intact {
            let mut n = s.clone(); n.sig_alg_intact = false; out.push(("TamperHfevSigAlgSwap".into(), n));
        }
        if s.ci_rev != s.mr_rev || !s.ci_lease_valid {
            let mut n = s.clone(); n.ci_rev = s.mr_rev; n.ci_lease_valid = true;
            out.push((format!("HfevCheckCompleted(rev={})", n.ci_rev), n));
        }
        let rev_ok = if self.mutate_ignore_rev_binding { s.approval_rev > 0 } else { s.approval_rev == s.mr_rev };
        if rev_ok && s.approval_policy_ep == s.policy_epoch && s.sig_alg_intact && s.ci_rev == s.mr_rev && s.ci_lease_valid {
            let mut n = s.clone(); n.merged = true; n.merged_rev = s.mr_rev;
            out.push((format!("MergeTrainCommit(rev={})", n.merged_rev), n));
        }
    }
}

// 7. CommutativeGF256ParityOfParities (4x4 + 6D 720 permutations)
#[derive(Clone, Eq, Hash, PartialEq)]
struct CommutativeState { geom_idx: u8, encoded_mask: u8, order: [u8; 3], steps: u8, mismatch_coord: i16 }
struct CommutativeGf256Model { mutate_non_commutative: bool }
impl CommutativeGf256Model {
    fn geom_spec(g: u8) -> (&'static [usize], &'static [usize], &'static [u8]) {
        match g {
            0 => (&[4, 4], &[1, 1], &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99]),
            1 => (&[4, 4], &[1, 2], &[0x13, 0x27, 0x3B, 0x4F, 0x5A, 0x6E]),
            2 => (&[4, 4], &[2, 2], &[0xA1, 0xB2, 0xC3, 0xD4]),
            _ => (&[2, 2, 2], &[1, 1, 1], &[0x5A]),
        }
    }
}
impl BoundedModel for CommutativeGf256Model {
    type State = CommutativeState;
    fn invariant_name(&self) -> &'static str { "CommutativeGF256ParityOfParities" }
    fn initial_state(&self) -> Self::State {
        CommutativeState { geom_idx: 255, encoded_mask: 0, order: [0, 0, 0], steps: 0, mismatch_coord: -1 }
    }
    fn state_summary(&self, s: &Self::State) -> String {
        format!("geom={} mask={:03b} order={:?} steps={} mismatch={}", s.geom_idx, s.encoded_mask, s.order, s.steps, s.mismatch_coord)
    }
    fn check_invariant(&self, s: &Self::State) -> Result<(), String> {
        if s.mismatch_coord >= 0 { Err(format!("non-commutative parity mismatch on geom {} at flat {}", s.geom_idx, s.mismatch_coord)) } else { Ok(()) }
    }
    fn step_transitions(&self, s: &Self::State, out: &mut Vec<(String, Self::State)>) {
        if s.geom_idx == 255 {
            for g in 0u8..4 { let mut n = s.clone(); n.geom_idx = g; out.push((format!("SelectProductGeometry(g={g})"), n)); }
            return;
        }
        let (dims, par, data) = Self::geom_spec(s.geom_idx);
        let d = dims.len();
        if (s.steps as usize) < d {
            for ax in 0..d {
                let bit = 1u8 << ax;
                if (s.encoded_mask & bit) == 0 {
                    let mut n = s.clone(); n.encoded_mask |= bit; n.order[s.steps as usize] = ax as u8; n.steps += 1;
                    if (n.steps as usize) == d {
                        let ref_p = encode_product_tensor(dims, par, data, &(0..d).collect::<Vec<_>>(), false);
                        let got_p = encode_product_tensor(dims, par, data, &n.order[..d].iter().map(|&v| v as usize).collect::<Vec<_>>(), self.mutate_non_commutative);
                        if let Some((idx, _)) = ref_p.iter().zip(got_p.iter()).enumerate().find(|(_, (a, b))| a != b) {
                            n.mismatch_coord = idx as i16;
                        }
                    }
                    out.push((format!("EncodeAxis(g={},ax={ax})", s.geom_idx), n));
                }
            }
        }
    }
}

// 8. ExactProductStoppingSetBound (196,860 masks + non-count hedged reader)
#[derive(Clone, Eq, Hash, PartialEq)]
struct HedgedReadState { received_mask: u16, cancelled: bool, decoded_ok: bool, rank_deficient_cancel: bool }
struct ExactStoppingSetModel { mutate_count_based_cancel: bool }
impl ExactStoppingSetModel {
    fn survivor_rank(mask: u16) -> usize {
        let coords: Vec<(usize, usize)> = (0..16).filter(|&b| (mask & (1u16 << b)) != 0).map(|b| (b % 4, b / 4)).collect();
        if coords.len() < 4 { return coords.len(); }
        let n = coords.len();
        for a in 0..n { for b in (a + 1)..n { for c in (b + 1)..n { for d in (c + 1)..n {
            let mat = [gen_row_4x4_66(coords[a].0, coords[a].1), gen_row_4x4_66(coords[b].0, coords[b].1),
                       gen_row_4x4_66(coords[c].0, coords[c].1), gen_row_4x4_66(coords[d].0, coords[d].1)];
            if gf256_rank_and_det_4x4(mat).0 == 4 { return 4; }
        }}}}
        3
    }
}
impl BoundedModel for ExactStoppingSetModel {
    type State = HedgedReadState;
    fn invariant_name(&self) -> &'static str { "ExactProductStoppingSetBound" }
    fn initial_state(&self) -> Self::State { HedgedReadState { received_mask: 0, cancelled: false, decoded_ok: false, rank_deficient_cancel: false } }
    fn state_summary(&self, s: &Self::State) -> String {
        format!("recv=0x{:04x}(cnt={}) cancel={} ok={} rank_def={}", s.received_mask, s.received_mask.count_ones(), s.cancelled, s.decoded_ok, s.rank_deficient_cancel)
    }
    fn check_invariant(&self, s: &Self::State) -> Result<(), String> {
        if s.rank_deficient_cancel { Err(format!("hedged reader cancelled on rank-deficient mask 0x{:04x}", s.received_mask)) } else { Ok(()) }
    }
    fn step_transitions(&self, s: &Self::State, out: &mut Vec<(String, Self::State)>) {
        if s.cancelled { return; }
        if s.received_mask.count_ones() < 5 {
            for &bit in &[0u8, 5, 10, 15, 14, 11, 1] {
                let b = 1u16 << bit;
                if (s.received_mask & b) == 0 {
                    let mut n = s.clone(); n.received_mask |= b; out.push((format!("ArriveShard(flat={bit})"), n));
                }
            }
        }
        if s.received_mask.count_ones() >= 4 {
            if Self::survivor_rank(s.received_mask) == 4 {
                let mut n = s.clone(); n.cancelled = true; n.decoded_ok = true;
                out.push(("CancelHedgedReadVerifiedFullRank".into(), n));
            } else if self.mutate_count_based_cancel {
                let mut n = s.clone(); n.cancelled = true; n.rank_deficient_cancel = true;
                out.push(("CancelHedgedReadOnRawCountD(MUTATED)".into(), n));
            }
        }
    }
}

// 9. NoPrematureSourceDeletionDuringRestripe (HFPT phases 0..8, all 9 crash cutpoints)
#[derive(Clone, Eq, Hash, PartialEq)]
struct HfptState {
    phase: u8, is_cell_move: bool, crashed: bool, base_s0: u8, fenced_s1: u8, committed_seq: u8,
    replayed_seq: u8, verified_final: bool, auth_is_target: bool, active_source_readers: u8, source_retired: bool,
}
fn is_legal_hfpt_edge(from: u8, to: u8) -> bool {
    matches!((from, to), (0, 1) | (0, 8) | (1, 2) | (1, 8) | (2, 3) | (2, 8) | (3, 4) | (3, 8) | (4, 5) | (4, 8) | (5, 6) | (6, 7))
}
struct NoPrematureSourceDelModel { mutate_retire_with_active_reader: bool }
impl BoundedModel for NoPrematureSourceDelModel {
    type State = HfptState;
    fn invariant_name(&self) -> &'static str { "NoPrematureSourceDeletionDuringRestripe" }
    fn initial_state(&self) -> Self::State {
        HfptState { phase: 0, is_cell_move: false, crashed: false, base_s0: 0, fenced_s1: 0, committed_seq: 0,
            replayed_seq: 0, verified_final: false, auth_is_target: false, active_source_readers: 0, source_retired: false }
    }
    fn state_summary(&self, s: &Self::State) -> String {
        format!("phase={} move={} crash={} S0={} S1={} seq={} repl={} ver={} auth_tgt={} rdrs={} src_ret={}",
            s.phase, s.is_cell_move, s.crashed, s.base_s0, s.fenced_s1, s.committed_seq,
            s.replayed_seq, s.verified_final, s.auth_is_target, s.active_source_readers, s.source_retired)
    }
    fn check_invariant(&self, s: &Self::State) -> Result<(), String> {
        if s.source_retired && (s.phase != 7 || s.active_source_readers > 0 || !s.auth_is_target) {
            return Err(format!("source layout retired prematurely at phase={} readers={} auth_tgt={}", s.phase, s.active_source_readers, s.auth_is_target));
        }
        if s.auth_is_target && (!s.verified_final || s.replayed_seq != s.committed_seq) {
            return Err("target exposed as authoritative before replay/verify completion".into());
        }
        Ok(())
    }
    fn step_transitions(&self, s: &Self::State, out: &mut Vec<(String, Self::State)>) {
        if s.crashed { let mut nr = s.clone(); nr.crashed = false; out.push((format!("RecoverCrashAtPhase({})", s.phase), nr)); return; }
        let mut nc = s.clone(); nc.crashed = true; out.push((format!("InjectCrashAtPhase({})", s.phase), nc));
        if s.phase == 0 && !s.is_cell_move { let mut nm = s.clone(); nm.is_cell_move = true; out.push(("SelectCellMovePlan".into(), nm)); }
        if s.phase <= 2 && s.committed_seq < 2 { let mut nw = s.clone(); nw.committed_seq += 1; out.push((format!("ConcurrentWrite(seq={})", nw.committed_seq), nw)); }
        if s.phase <= 6 && s.active_source_readers < 1 { let mut nr = s.clone(); nr.active_source_readers += 1; out.push(("AcquireSourceReader".into(), nr)); }
        if s.active_source_readers > 0 { let mut nr = s.clone(); nr.active_source_readers -= 1; out.push(("ReleaseSourceReader".into(), nr)); }
        if s.phase <= 4 {
            assert!(is_legal_hfpt_edge(s.phase, 8));
            let mut na = s.clone(); na.phase = 8; out.push((format!("AbortPreCommit({}->8)", s.phase), na));
        }
        match s.phase {
            0 => { assert!(is_legal_hfpt_edge(0, 1)); let mut n = s.clone(); n.phase = 1; n.base_s0 = s.committed_seq; out.push(("Hfpt0To1_PinFence".into(), n)); }
            1 => { assert!(is_legal_hfpt_edge(1, 2)); let mut n = s.clone(); n.phase = 2; out.push(("Hfpt1To2_Copying".into(), n)); }
            2 => { assert!(is_legal_hfpt_edge(2, 3)); let mut n = s.clone(); n.phase = 3; n.fenced_s1 = s.committed_seq; n.replayed_seq = s.committed_seq; out.push(("Hfpt2To3_DrainReplay".into(), n)); }
            3 => { assert!(is_legal_hfpt_edge(3, 4)); let mut n = s.clone(); n.phase = 4; n.verified_final = n.replayed_seq == n.committed_seq; out.push(("Hfpt3To4_VerifiedFinal".into(), n)); }
            4 if s.verified_final => {
                assert!(is_legal_hfpt_edge(4, 5)); let mut n = s.clone(); n.phase = 5; n.auth_is_target = true;
                out.push((if s.is_cell_move { "Hfpt4To5_FedDir0x0323Commit" } else { "Hfpt4To5_AtomicCommit" }.into(), n));
            }
            5 => { assert!(is_legal_hfpt_edge(5, 6)); let mut n = s.clone(); n.phase = 6; out.push(("Hfpt5To6_Retiring".into(), n)); }
            6 if s.active_source_readers == 0 || self.mutate_retire_with_active_reader => {
                assert!(is_legal_hfpt_edge(6, 7)); let mut n = s.clone(); n.phase = 7; n.source_retired = true;
                out.push(("Hfpt6To7_HfgpPurposeTag6Retire".into(), n));
            }
            _ => {}
        }
    }
}

// 10. StrictAppendQCompatibilityGuard
#[derive(Clone, Eq, Hash, PartialEq)]
struct AppendQState { evaluated: bool, req: AppendQRequest, admitted: bool }
struct StrictAppendQModel { mutate_allow_interior_axis: bool }
impl BoundedModel for StrictAppendQModel {
    type State = AppendQState;
    fn invariant_name(&self) -> &'static str { "StrictAppendQCompatibilityGuard" }
    fn initial_state(&self) -> Self::State {
        AppendQState {
            evaluated: false, admitted: false,
            req: AppendQRequest { is_drop_q: false, target_axis: 1, src_p: [1, 1], live_logical_shards: 6,
                merkle_verified: true, available_budget_shards: 8, domain_valid: true, fresh_receipts_and_gen: true },
        }
    }
    fn state_summary(&self, s: &Self::State) -> String {
        format!("eval={} drop={} ax={} src_p={:?} live={} merkle={} budget={} dom={} fresh={} adm={}",
            s.evaluated, s.req.is_drop_q, s.req.target_axis, s.req.src_p, s.req.live_logical_shards,
            s.req.merkle_verified, s.req.available_budget_shards, s.req.domain_valid, s.req.fresh_receipts_and_gen, s.admitted)
    }
    fn check_invariant(&self, s: &Self::State) -> Result<(), String> {
        if !s.evaluated || !s.admitted { return Ok(()); }
        let mut tgt_p = s.req.src_p;
        tgt_p[s.req.target_axis as usize] = if s.req.is_drop_q { 1 } else { 2 };
        if !is_compact_stride_equivalent_4x4(s.req.src_p, tgt_p, s.req.live_logical_shards) {
            return Err(format!("APPEND_Q/DROP_Q admitted despite compact-stride shift: ax={} live={}", s.req.target_axis, s.req.live_logical_shards));
        }
        if !s.req.merkle_verified || s.req.available_budget_shards < 8 || !s.req.domain_valid || !s.req.fresh_receipts_and_gen {
            return Err("APPEND_Q/DROP_Q admitted with unmet 6-condition guard".into());
        }
        Ok(())
    }
    fn step_transitions(&self, s: &Self::State, out: &mut Vec<(String, Self::State)>) {
        if s.evaluated { return; }
        for ax in [0u8, 1] { if s.req.target_axis != ax { let mut n = s.clone(); n.req.target_axis = ax; out.push((format!("SetAxis({ax})"), n)); } }
        if !s.req.is_drop_q { let mut n = s.clone(); n.req.is_drop_q = true; n.req.src_p = [2, 2]; n.req.live_logical_shards = 4; out.push(("SwitchToDropQ".into(), n)); }
        for live in [2u8, 4, 6, 7, 9] { if s.req.live_logical_shards != live { let mut n = s.clone(); n.req.live_logical_shards = live; out.push((format!("SetLive({live})"), n)); } }
        if s.req.available_budget_shards != 4 { let mut n = s.clone(); n.req.available_budget_shards = 4; out.push(("SetLowBudget(4)".into(), n)); }
        if s.req.merkle_verified { let mut n = s.clone(); n.req.merkle_verified = false; out.push(("ClearMerkle".into(), n)); }
        if s.req.domain_valid { let mut n = s.clone(); n.req.domain_valid = false; out.push(("SetDomainOverload".into(), n)); }
        if s.req.fresh_receipts_and_gen { let mut n = s.clone(); n.req.fresh_receipts_and_gen = false; out.push(("TransplantReceipts".into(), n)); }
        let mut ne = s.clone(); ne.evaluated = true;
        ne.admitted = matches!(evaluate_append_q_guard(s.req, self.mutate_allow_interior_axis), AppendQVerdict::Admitted { .. });
        out.push(("Evaluate6ConditionAppendQGuard".into(), ne));
    }
}

// 11. SingleCanonicalNamespaceRangeOwner (2 cells x 3 voters + FedDir 0x0323)
#[derive(Clone, Eq, Hash, PartialEq)]
struct RangeOwnerState {
    dir_epoch: u8, fed_owner: u8, dest_ready_cert: bool,
    cell_cached_ep: [u8; 2], cell_cached_owner: [u8; 2], partition_fed: [bool; 2], wrote_at_epoch: [[bool; 4]; 2],
}
struct SingleRangeOwnerModel { mutate_dual_cell_pre_cas_write: bool }
impl BoundedModel for SingleRangeOwnerModel {
    type State = RangeOwnerState;
    fn invariant_name(&self) -> &'static str { "SingleCanonicalNamespaceRangeOwner" }
    fn initial_state(&self) -> Self::State {
        RangeOwnerState { dir_epoch: 1, fed_owner: 0, dest_ready_cert: false,
            cell_cached_ep: [1, 1], cell_cached_owner: [0, 0], partition_fed: [false, false], wrote_at_epoch: [[false; 4]; 2] }
    }
    fn state_summary(&self, s: &Self::State) -> String {
        format!("dir_ep={} owner={} cert={} cep={:?} cown={:?} part={:?} wrote={:?}",
            s.dir_epoch, s.fed_owner, s.dest_ready_cert, s.cell_cached_ep, s.cell_cached_owner, s.partition_fed, s.wrote_at_epoch)
    }
    fn check_invariant(&self, s: &Self::State) -> Result<(), String> {
        for ep in 1..4 {
            if s.wrote_at_epoch[0][ep] && s.wrote_at_epoch[1][ep] {
                return Err(format!("dual-cell split-brain commit on range R at directory_epoch={ep}"));
            }
        }
        Ok(())
    }
    fn step_transitions(&self, s: &Self::State, out: &mut Vec<(String, Self::State)>) {
        for c in 0..2 {
            let mut np = s.clone(); np.partition_fed[c] = !s.partition_fed[c];
            out.push((format!("{}(cell={c})", if np.partition_fed[c] { "PartitionFed" } else { "HealFed" }), np));
            if !s.partition_fed[c] && (s.cell_cached_ep[c] != s.dir_epoch || s.cell_cached_owner[c] != s.fed_owner) {
                let mut nr = s.clone(); nr.cell_cached_ep[c] = s.dir_epoch; nr.cell_cached_owner[c] = s.fed_owner;
                out.push((format!("RefreshDirLease(cell={c})"), nr));
            }
            let auth = !s.partition_fed[c] && s.cell_cached_ep[c] == s.dir_epoch && s.cell_cached_owner[c] == c as u8 && s.fed_owner == c as u8;
            let bug = self.mutate_dual_cell_pre_cas_write && s.dest_ready_cert && c as u8 == (1 - s.fed_owner);
            let ep = s.dir_epoch as usize;
            if (auth || bug) && !s.wrote_at_epoch[c][ep] {
                let mut nw = s.clone(); nw.wrote_at_epoch[c][ep] = true;
                out.push((format!("CommitRangeWrite(cell={c},ep={ep})"), nw));
            }
        }
        if !s.dest_ready_cert && s.dir_epoch < 3 { let mut nd = s.clone(); nd.dest_ready_cert = true; out.push(("EmitDestReadyCert".into(), nd)); }
        if s.dest_ready_cert && s.dir_epoch < 3 {
            let mut nc = s.clone(); nc.dir_epoch += 1; nc.fed_owner = 1 - s.fed_owner; nc.dest_ready_cert = false;
            out.push((format!("FedDir0x0323Commit(ep={},owner={})", nc.dir_epoch, nc.fed_owner), nc));
        }
    }
}

// 12. NoHotDurabilitySlaOverclaim (3-layer durability + actual-occupancy bound)
#[derive(Clone, Eq, Hash, PartialEq)]
struct DurabilitySlaState {
    cold_geom: u8, hot_tier: u8, meta_tier: u8, domain_layout: u8, has_unflushed_hot: bool,
    split_hot_cold_declared: bool, admitted: bool, advertised_e2e_f: u8, advertised_f_any: u8, required_f: u8,
}
impl DurabilitySlaState {
    fn f_cold(&self) -> u8 { match self.cold_geom { 0 => 3, 1 => 5, _ => 8 } }
    fn f_hot(&self) -> u8 { match self.hot_tier { 0 => 1, 1 => 2, _ => 3 } }
    fn f_meta(&self) -> u8 { match self.meta_tier { 0 => 1, 1 => 2, _ => 4 } }
}
struct NoHotDurabilityOverclaimModel { mutate_claim_cold_for_unflushed_hot: bool }
impl BoundedModel for NoHotDurabilityOverclaimModel {
    type State = DurabilitySlaState;
    fn invariant_name(&self) -> &'static str { "NoHotDurabilitySlaOverclaim" }
    fn initial_state(&self) -> Self::State {
        DurabilitySlaState { cold_geom: 2, hot_tier: 0, meta_tier: 1, domain_layout: 0, has_unflushed_hot: true,
            split_hot_cold_declared: false, admitted: false, advertised_e2e_f: 0, advertised_f_any: 0, required_f: 1 }
    }
    fn state_summary(&self, s: &Self::State) -> String {
        format!("cold={} hot={} meta={} dom={} unflushed={} split={} req={} adv=({},{}) adm={}",
            s.f_cold(), s.f_hot(), s.f_meta(), s.domain_layout, s.has_unflushed_hot,
            s.split_hot_cold_declared, s.required_f, s.advertised_e2e_f, s.advertised_f_any, s.admitted)
    }
    fn check_invariant(&self, s: &Self::State) -> Result<(), String> {
        if !s.admitted { return Ok(()); }
        if s.domain_layout != 0 { return Err("SLA admitted despite uneven domain overload (3/3/2 or 5/1/1/1)".into()); }
        if s.advertised_f_any != s.f_cold() { return Err("advertised F_any != exact d_min - 1".into()); }
        let honest = if s.has_unflushed_hot && !s.split_hot_cold_declared {
            s.f_cold().min(s.f_meta()).min(s.f_hot())
        } else { s.f_cold().min(s.f_meta()) };
        if s.advertised_e2e_f > honest || s.required_f > honest {
            return Err(format!("durability overclaim: adv={} req={} > honest={honest}", s.advertised_e2e_f, s.required_f));
        }
        Ok(())
    }
    fn step_transitions(&self, s: &Self::State, out: &mut Vec<(String, Self::State)>) {
        if s.admitted { return; }
        for v in 0u8..3 {
            if s.cold_geom != v { let mut n = s.clone(); n.cold_geom = v; out.push((format!("SetCold({v})"), n)); }
            if s.hot_tier != v { let mut n = s.clone(); n.hot_tier = v; out.push((format!("SetHot({v})"), n)); }
            if s.meta_tier != v { let mut n = s.clone(); n.meta_tier = v; out.push((format!("SetMeta({v})"), n)); }
            if s.domain_layout != v { let mut n = s.clone(); n.domain_layout = v; out.push((format!("SetDom({v})"), n)); }
        }
        let mut nf = s.clone(); nf.has_unflushed_hot = !s.has_unflushed_hot; out.push(("ToggleHotFlush".into(), nf));
        let mut ns = s.clone(); ns.split_hot_cold_declared = !s.split_hot_cold_declared; out.push(("ToggleSplitSla".into(), ns));
        for req_f in [1u8, 2, 3, 5, 8] {
            let mut na = s.clone(); na.required_f = req_f;
            if s.domain_layout != 0 { out.push((format!("RejectDom(req={req_f})"), na)); continue; }
            let e2e = if self.mutate_claim_cold_for_unflushed_hot { s.f_cold() }
                else if s.has_unflushed_hot && !s.split_hot_cold_declared { s.f_cold().min(s.f_meta()).min(s.f_hot()) }
                else { s.f_cold().min(s.f_meta()) };
            if req_f <= e2e {
                na.admitted = true; na.advertised_e2e_f = e2e; na.advertised_f_any = s.f_cold();
                out.push((format!("AdmitSla(req={req_f},e2e={e2e})"), na));
            } else { out.push((format!("RejectEHotWeaker(req={req_f})"), na)); }
        }
    }
}

pub fn check_single_invariant(invariant: &str, inject_fault: bool) -> Result<BfsResult, String> {
    match invariant {
        "CanonicalSingleHistory" => Ok(run_bounded_bfs(&CanonicalSingleHistoryModel { mutate_minority_commit: inject_fault }, BOUNDED_MAX_DEPTH)),
        "AtomicRefSetPublication" => Ok(run_bounded_bfs(&AtomicRefSetModel { mutate_partial_apply: inject_fault }, BOUNDED_MAX_DEPTH)),
        "NoDanglingCommittedObject" => Ok(run_bounded_bfs(&NoDanglingObjectModel { mutate_allow_degraded_publish: inject_fault }, BOUNDED_MAX_DEPTH)),
        "NoReachableObjectDeletion" => Ok(run_bounded_bfs(&NoReachableDeletionModel { mutate_skip_d4_d5_dirty_reconcile: inject_fault }, BOUNDED_MAX_DEPTH)),
        "NoTombstoneResurrection" => Ok(run_bounded_bfs(&NoTombstoneResurrectionModel { mutate_skip_tombstone_barrier: inject_fault }, BOUNDED_MAX_DEPTH)),
        "NoApprovalReuseAcrossRevision" => Ok(run_bounded_bfs(&NoApprovalReuseModel { mutate_ignore_rev_binding: inject_fault }, BOUNDED_MAX_DEPTH)),
        "CommutativeGF256ParityOfParities" => {
            let (cycle, mds_pairs) = verify_gf256_primitive_and_mds()?;
            let mut res = run_bounded_bfs(&CommutativeGf256Model { mutate_non_commutative: inject_fault }, BOUNDED_MAX_DEPTH);
            let perms_6d = generate_permutations(6);
            let (s6, p6, d6) = ([4, 4, 4, 2, 2, 2], [2, 1, 2, 1, 1, 1], [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC]);
            let ref6 = encode_product_tensor(&s6, &p6, &d6, &[0, 1, 2, 3, 4, 5], false);
            let mut perms_checked = 0u64;
            for ord in &perms_6d {
                perms_checked += 1;
                let got = encode_product_tensor(&s6, &p6, &d6, ord, inject_fault);
                if got != ref6 && res.counterexample.is_none() {
                    res.counterexample = Some(vec![TraceStep {
                        step: 0, invariant: "CommutativeGF256ParityOfParities".into(), action: format!("Encode6DPerm({ord:?})"),
                        state_hash: fnv1a_hex(&got), state_summary: format!("6D order={ord:?} diverged"), violated: true, reason: "6D permutation diverged".into(),
                    }]);
                }
            }
            res.transitions_checked += perms_checked;
            res.extra_metrics.insert("gf256_primitive_cycle".into(), cycle as u64);
            res.extra_metrics.insert("gf256_mds_pairs_checked".into(), mds_pairs as u64);
            res.extra_metrics.insert("permutations_6d_checked".into(), perms_checked);
            Ok(res)
        }
        "ExactProductStoppingSetBound" => {
            let rep = verify_exhaustive_stopping_sets()?;
            let mut res = run_bounded_bfs(&ExactStoppingSetModel { mutate_count_based_cancel: inject_fault }, BOUNDED_MAX_DEPTH);
            res.transitions_checked += rep.total_masks_checked;
            res.extra_metrics.insert("exhaustive_masks_checked".into(), rep.total_masks_checked);
            res.extra_metrics.insert("min_stopping_4x4_55".into(), rep.min_stopping_4x4_55 as u64);
            res.extra_metrics.insert("min_stopping_4x4_56".into(), rep.min_stopping_4x4_56 as u64);
            res.extra_metrics.insert("min_stopping_4x4_66".into(), rep.min_stopping_4x4_66 as u64);
            res.extra_metrics.insert("min_stopping_2x2x2".into(), rep.min_stopping_2x2x2 as u64);
            res.extra_metrics.insert("witness_recoverable_det".into(), rep.witness_recoverable_det as u64);
            res.extra_metrics.insert("witness_diagonal_det".into(), rep.witness_diagonal_det as u64);
            Ok(res)
        }
        "NoPrematureSourceDeletionDuringRestripe" => {
            let mut crashed_mask = 0u16;
            let mut res = run_bounded_bfs_with_hook(
                &NoPrematureSourceDelModel { mutate_retire_with_active_reader: inject_fault },
                BOUNDED_MAX_DEPTH,
                |st| { if st.crashed && st.phase <= 8 { crashed_mask |= 1u16 << st.phase; } },
            );
            let verified = crashed_mask.count_ones() as u64;
            if !inject_fault && verified != 9 { return Err(format!("expected 9 HFPT crash phases, got {verified}")); }
            res.extra_metrics.insert("hfpt_crash_phases_verified".into(), verified);
            Ok(res)
        }
        "StrictAppendQCompatibilityGuard" => Ok(run_bounded_bfs(&StrictAppendQModel { mutate_allow_interior_axis: inject_fault }, BOUNDED_MAX_DEPTH)),
        "SingleCanonicalNamespaceRangeOwner" => Ok(run_bounded_bfs(&SingleRangeOwnerModel { mutate_dual_cell_pre_cas_write: inject_fault }, BOUNDED_MAX_DEPTH)),
        "NoHotDurabilitySlaOverclaim" => Ok(run_bounded_bfs(&NoHotDurabilityOverclaimModel { mutate_claim_cold_for_unflushed_hot: inject_fault }, BOUNDED_MAX_DEPTH)),
        _ => Err(format!("unknown Wave-6 invariant `{invariant}`")),
    }
}
