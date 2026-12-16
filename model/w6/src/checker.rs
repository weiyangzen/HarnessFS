//! Certificate generation, validation, and negative fault-injection mutation
//! counterexample verification for all 12 Wave-6 formal invariants.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::json::{encode_pretty, get_bool, get_str, get_u64, parse_json, JsonVal};
use crate::state::{check_single_invariant, TraceStep};
use crate::{
    ALL_W6_INVARIANTS, BOUNDED_CELLS, BOUNDED_MAX_DEPTH, BOUNDED_SEED, BOUNDED_VOTERS_PER_CELL,
    MODEL_W6_SCHEMA_VERSION, VERIFICATION_KIND,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvariantRecord {
    pub name: String, pub status: String, pub violations: u64,
    pub explored_states: u64, pub transitions_checked: u64, pub max_depth_reached: u64,
    pub metrics: BTreeMap<String, u64>, pub counterexample: Option<Vec<TraceStep>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelW6Certificate {
    pub invariants: Vec<InvariantRecord>,
    pub total_explored_states: u64, pub total_transitions_checked: u64, pub total_violations: u64,
}

impl ModelW6Certificate {
    pub fn passed(&self) -> bool {
        self.total_violations == 0
            && self.invariants.len() == ALL_W6_INVARIANTS.len()
            && self.invariants.iter().all(|r| r.status == "PASS")
    }

    pub fn to_json_val(&self) -> JsonVal {
        let mut bounds = BTreeMap::new();
        bounds.insert("cells".into(), JsonVal::Uint(BOUNDED_CELLS as u64));
        bounds.insert("voters_per_cell".into(), JsonVal::Uint(BOUNDED_VOTERS_PER_CELL as u64));
        bounds.insert("product_stripe_geometry".into(), JsonVal::Str("4x4".into()));
        bounds.insert("max_depth".into(), JsonVal::Uint(BOUNDED_MAX_DEPTH as u64));
        bounds.insert("hfpt_crash_phases".into(), JsonVal::Arr((0u64..=8).map(JsonVal::Uint).collect()));
        bounds.insert("asymmetric_partitions".into(), JsonVal::Bool(true));
        bounds.insert("fairness".into(), JsonVal::Str("weak_liveness_on_non_crashed_nodes".into()));

        let inv_arr: Vec<JsonVal> = self.invariants.iter().map(|rec| {
            let mut m = BTreeMap::new();
            m.insert("name".into(), JsonVal::Str(rec.name.clone()));
            m.insert("status".into(), JsonVal::Str(rec.status.clone()));
            m.insert("violations".into(), JsonVal::Uint(rec.violations));
            m.insert("explored_states".into(), JsonVal::Uint(rec.explored_states));
            m.insert("transitions_checked".into(), JsonVal::Uint(rec.transitions_checked));
            m.insert("max_depth_reached".into(), JsonVal::Uint(rec.max_depth_reached));
            m.insert("state_bounds".into(), JsonVal::Obj(bounds.clone()));
            let metrics_obj = rec.metrics.iter().map(|(k, v)| (k.clone(), JsonVal::Uint(*v))).collect();
            m.insert("metrics".into(), JsonVal::Obj(metrics_obj));
            JsonVal::Obj(m)
        }).collect();

        let passed_cnt = self.invariants.iter().filter(|r| r.status == "PASS").count() as u64;
        let mut summary = BTreeMap::new();
        summary.insert("invariants_total".into(), JsonVal::Uint(ALL_W6_INVARIANTS.len() as u64));
        summary.insert("invariants_passed".into(), JsonVal::Uint(passed_cnt));
        summary.insert("total_violations".into(), JsonVal::Uint(self.total_violations));
        summary.insert("total_explored_states".into(), JsonVal::Uint(self.total_explored_states));
        summary.insert("total_transitions_checked".into(), JsonVal::Uint(self.total_transitions_checked));
        summary.insert("status".into(), JsonVal::Str(if self.passed() { "PASS" } else { "FAIL" }.into()));

        let mut root = BTreeMap::new();
        root.insert("schema_version".into(), JsonVal::Str(MODEL_W6_SCHEMA_VERSION.into()));
        root.insert("verification_kind".into(), JsonVal::Str(VERIFICATION_KIND.into()));
        root.insert("is_unbounded_proof".into(), JsonVal::Bool(false));
        root.insert("scope_disclaimer".into(), JsonVal::Str(
            "Bounded finite-state model check within frozen Wave-6 state bounds; not an unbounded formal proof.".into()
        ));
        root.insert("seed".into(), JsonVal::Uint(BOUNDED_SEED));
        root.insert("state_bounds".into(), JsonVal::Obj(bounds));
        root.insert("summary".into(), JsonVal::Obj(summary));
        root.insert("invariants".into(), JsonVal::Arr(inv_arr));
        JsonVal::Obj(root)
    }

    pub fn to_pretty_json(&self) -> String { encode_pretty(&self.to_json_val()) }
}

pub fn run_all_invariants() -> Result<ModelW6Certificate, String> {
    let mut records = Vec::with_capacity(ALL_W6_INVARIANTS.len());
    let (mut total_states, mut total_transitions, mut total_violations) = (0u64, 0u64, 0u64);
    for &inv in &ALL_W6_INVARIANTS {
        let res = check_single_invariant(inv, false)?;
        let violations = u64::from(res.counterexample.is_some());
        total_states += res.explored_states;
        total_transitions += res.transitions_checked;
        total_violations += violations;
        records.push(InvariantRecord {
            name: inv.into(), status: if violations == 0 { "PASS" } else { "FAIL" }.into(), violations,
            explored_states: res.explored_states, transitions_checked: res.transitions_checked,
            max_depth_reached: res.max_depth_reached as u64, metrics: res.extra_metrics, counterexample: res.counterexample,
        });
    }
    Ok(ModelW6Certificate { invariants: records, total_explored_states: total_states,
        total_transitions_checked: total_transitions, total_violations })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MutationOutcome { pub invariant: String, pub trace_steps: usize, pub ndjson: String }

pub fn run_mutation_suite(counterexample_dir: Option<&Path>) -> Result<Vec<MutationOutcome>, String> {
    if let Some(dir) = counterexample_dir {
        fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    }
    let mut outcomes = Vec::with_capacity(ALL_W6_INVARIANTS.len());
    for &inv in &ALL_W6_INVARIANTS {
        let res = check_single_invariant(inv, true)?;
        let trace = res.counterexample.ok_or_else(|| format!("mutation `{inv}` produced 0 counterexamples"))?;
        let last = trace.last().ok_or_else(|| format!("empty counterexample `{inv}`"))?;
        if !last.violated || last.invariant != inv {
            return Err(format!("mutation final step mismatch for `{inv}`"));
        }
        let mut ndjson = String::new();
        for step in &trace {
            let line = step.to_ndjson_line();
            let _ = parse_json(&line).map_err(|e| format!("invalid NDJSON `{inv}`: {e}"))?;
            ndjson.push_str(&line);
            ndjson.push('\n');
        }
        if let Some(dir) = counterexample_dir {
            let p = dir.join(format!("{inv}.ndjson"));
            fs::write(&p, &ndjson).map_err(|e| format!("write {}: {e}", p.display()))?;
        }
        outcomes.push(MutationOutcome { invariant: inv.into(), trace_steps: trace.len(), ndjson });
    }
    Ok(outcomes)
}

pub fn validate_certificate_json(raw: &str) -> Result<u64, String> {
    let val = parse_json(raw)?;
    let root = val.as_obj()?;
    if get_str(root, "schema_version")? != MODEL_W6_SCHEMA_VERSION { return Err("unexpected schema_version".into()); }
    if get_str(root, "verification_kind")? != VERIFICATION_KIND { return Err("verification_kind != bounded_model_check".into()); }
    if get_bool(root, "is_unbounded_proof")? { return Err("is_unbounded_proof MUST be false".into()); }
    if get_u64(root, "seed")? != BOUNDED_SEED { return Err("unexpected seed".into()); }
    let bounds = root.get("state_bounds").ok_or("missing state_bounds")?.as_obj()?;
    if get_u64(bounds, "cells")? != BOUNDED_CELLS as u64
        || get_u64(bounds, "voters_per_cell")? != BOUNDED_VOTERS_PER_CELL as u64
        || get_str(bounds, "product_stripe_geometry")? != "4x4"
        || get_u64(bounds, "max_depth")? != BOUNDED_MAX_DEPTH as u64
        || !get_bool(bounds, "asymmetric_partitions")?
        || get_str(bounds, "fairness")? != "weak_liveness_on_non_crashed_nodes"
    { return Err("frozen Wave-6 state_bounds mismatch".into()); }
    let phases = bounds.get("hfpt_crash_phases").ok_or("missing hfpt_crash_phases")?.as_arr()?;
    if phases.len() != 9 || phases.iter().enumerate().any(|(i, p)| p.as_u64().ok() != Some(i as u64)) {
        return Err("hfpt_crash_phases must be [0..8]".into());
    }
    let summary = root.get("summary").ok_or("missing summary")?.as_obj()?;
    if get_str(summary, "status")? != "PASS" || get_u64(summary, "total_violations")? != 0
        || get_u64(summary, "invariants_total")? != 12 || get_u64(summary, "invariants_passed")? != 12
    { return Err("certificate summary is not 12/12 PASS with 0 violations".into()); }
    let invs = root.get("invariants").ok_or("missing invariants")?.as_arr()?;
    if invs.len() != 12 { return Err("expected 12 invariants".into()); }
    let mut sum_states = 0u64;
    for (idx, item) in invs.iter().enumerate() {
        let obj = item.as_obj()?;
        let name = get_str(obj, "name")?;
        if name != ALL_W6_INVARIANTS[idx] || get_str(obj, "status")? != "PASS" || get_u64(obj, "violations")? != 0 {
            return Err(format!("invariant[{idx}] `{name}` failed validation"));
        }
        let (st, tr) = (get_u64(obj, "explored_states")?, get_u64(obj, "transitions_checked")?);
        if st == 0 || tr == 0 { return Err(format!("invariant `{name}` has 0 explored states/transitions")); }
        sum_states += st;
        let metrics = obj.get("metrics").ok_or("missing metrics")?.as_obj()?;
        if name == "CommutativeGF256ParityOfParities" && get_u64(metrics, "permutations_6d_checked")? != 720 { return Err("missing 720 6D permutations".into()); }
        if name == "ExactProductStoppingSetBound" && get_u64(metrics, "exhaustive_masks_checked")? != 196_860 { return Err("missing 196,860 masks".into()); }
        if name == "NoPrematureSourceDeletionDuringRestripe" && get_u64(metrics, "hfpt_crash_phases_verified")? != 9 { return Err("missing 9 HFPT crash phases".into()); }
    }
    if sum_states != get_u64(summary, "total_explored_states")? { return Err("total_explored_states mismatch".into()); }
    Ok(sum_states)
}
