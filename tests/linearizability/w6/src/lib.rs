//! Wave-6 multi-cell / `CertifiedRootTxnV2` / `HFPT` (`0x0323`) linearizability
//! verifier. Performs real-time Wing & Gong backtracking linearization search
//! while enforcing single canonical range owner, monotonic epoch fencing,
//! majority Raft quorum, atomic multi-ref batches, strict 5-key idempotency,
//! and phase-5 cutover / phase-7 retirement rules.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::File;
use std::hash::{Hash, Hasher};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

pub const W6_LINEARIZABILITY_SCHEMA_V1: &str = "harnessfs.w6_linearizability.v1";
const MAX_HISTORY_BYTES: usize = 16 * 1024 * 1024;
const MAX_OPS_PER_RANGE: usize = 64;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct W6LinearizabilityReport {
    pub records_parsed: u64, pub ranges_verified: u64, pub linearized_ops: u64,
    pub cell_moves_verified: u64, pub dedup_retries_verified: u64,
    pub rejected_ops_verified: u64, pub hfpt_retires_verified: u64,
}

impl W6LinearizabilityReport {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"status\":\"PASS\",\"records_parsed\":{},\"ranges_verified\":{},\"linearized_ops\":{},\"cell_moves_verified\":{},\"dedup_retries_verified\":{},\"rejected_ops_verified\":{},\"hfpt_retires_verified\":{}}}",
            self.records_parsed, self.ranges_verified, self.linearized_ops,
            self.cell_moves_verified, self.dedup_retries_verified,
            self.rejected_ops_verified, self.hfpt_retires_verified
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum JVal { Bool(bool), Uint(u64), Str(String), Obj(BTreeMap<String, JVal>) }

struct JParser<'a> { b: &'a [u8], p: usize }
impl<'a> JParser<'a> {
    fn parse_obj(s: &'a str) -> Result<BTreeMap<String, JVal>, String> {
        let mut me = Self { b: s.as_bytes(), p: 0 };
        let v = me.val(0)?;
        me.ws();
        if me.p != me.b.len() { return Err("trailing JSON bytes".into()); }
        match v { JVal::Obj(m) => Ok(m), _ => Err("expected JSON object".into()) }
    }
    fn ws(&mut self) { while self.p < self.b.len() && matches!(self.b[self.p], b' ' | b'\t' | b'\r' | b'\n') { self.p += 1; } }
    fn peek(&mut self) -> Option<u8> { self.ws(); self.b.get(self.p).copied() }
    fn val(&mut self, d: usize) -> Result<JVal, String> {
        if d > 24 { return Err("JSON depth exceeded".into()); }
        match self.peek().ok_or("EOF")? {
            b'{' => self.obj(d + 1),
            b'"' => self.str().map(JVal::Str),
            b't' if self.b[self.p..].starts_with(b"true") => { self.p += 4; Ok(JVal::Bool(true)) }
            b'f' if self.b[self.p..].starts_with(b"false") => { self.p += 5; Ok(JVal::Bool(false)) }
            b'0'..=b'9' => self.uint().map(JVal::Uint),
            c => Err(format!("unexpected JSON token 0x{c:02x}")),
        }
    }
    fn uint(&mut self) -> Result<u64, String> {
        let st = self.p;
        if self.b[self.p] == b'0' {
            self.p += 1;
            if matches!(self.b.get(self.p), Some(b'0'..=b'9' | b'.')) { return Err("invalid zero/float".into()); }
            return Ok(0);
        }
        while self.p < self.b.len() && self.b[self.p].is_ascii_digit() { self.p += 1; }
        if matches!(self.b.get(self.p), Some(b'.' | b'e' | b'E')) { return Err("floats forbidden".into()); }
        std::str::from_utf8(&self.b[st..self.p]).map_err(|_| "utf8")?.parse::<u64>().map_err(|_| "u64 overflow".into())
    }
    fn str(&mut self) -> Result<String, String> {
        if self.b.get(self.p) != Some(&b'"') { return Err("expected string".into()); }
        self.p += 1;
        let mut out = String::new();
        while self.p < self.b.len() {
            let c = self.b[self.p]; self.p += 1;
            if c == b'"' { return Ok(out); }
            if c == b'\\' {
                let e = *self.b.get(self.p).ok_or("short escape")?; self.p += 1;
                match e { b'"' => out.push('"'), b'\\' => out.push('\\'), b'n' => out.push('\n'), b'r' => out.push('\r'), b't' => out.push('\t'), _ => return Err("bad escape".into()) }
            } else if c < 0x20 { return Err("control char".into()); } else { out.push(c as char); }
        }
        Err("unterminated string".into())
    }
    fn obj(&mut self, d: usize) -> Result<JVal, String> {
        self.p += 1;
        let mut m = BTreeMap::new();
        if self.peek() == Some(b'}') { self.p += 1; return Ok(JVal::Obj(m)); }
        loop {
            self.ws();
            let k = self.str()?;
            if self.peek() != Some(b':') { return Err("expected `:`".into()); }
            self.p += 1;
            let v = self.val(d)?;
            if m.insert(k.clone(), v).is_some() { return Err(format!("duplicate key `{k}`")); }
            match self.peek() { Some(b',') => self.p += 1, Some(b'}') => { self.p += 1; return Ok(JVal::Obj(m)); } _ => return Err("expected `,` or `}`".into()) }
        }
    }
}

fn req_str<'a>(m: &'a BTreeMap<String, JVal>, k: &str) -> Result<&'a str, String> {
    match m.get(k) { Some(JVal::Str(s)) => Ok(s.as_str()), _ => Err(format!("missing/invalid `{k}`")) }
}
fn opt_str<'a>(m: &'a BTreeMap<String, JVal>, k: &str) -> Result<Option<&'a str>, String> {
    match m.get(k) { None => Ok(None), Some(JVal::Str(s)) => Ok(Some(s.as_str())), _ => Err(format!("invalid `{k}`")) }
}
fn req_u64(m: &BTreeMap<String, JVal>, k: &str) -> Result<u64, String> {
    match m.get(k) { Some(JVal::Uint(u)) => Ok(*u), _ => Err(format!("missing/invalid `{k}`")) }
}
fn req_bool(m: &BTreeMap<String, JVal>, k: &str) -> Result<bool, String> {
    match m.get(k) { Some(JVal::Bool(b)) => Ok(*b), _ => Err(format!("missing/invalid `{k}`")) }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Outcome { Ok, Rejected, Uncertain }
impl Outcome {
    fn parse(s: &str) -> Result<Self, String> {
        match s { "ok" => Ok(Self::Ok), "rejected" => Ok(Self::Rejected), "uncertain" => Ok(Self::Uncertain), _ => Err(format!("unknown outcome `{s}`")) }
    }
}

#[derive(Clone, Debug)]
enum OpPayload {
    ReadRef { cell_id: u64, dir_epoch: u64, auth_epoch: u64, ref_name: String, observed_value: String, observed_gen: u64 },
    CertifiedRootTxn {
        cell_id: u64, dir_epoch: u64, auth_epoch: u64, idem_key: String, request_digest: String,
        ref_name: String, ref_name_2: Option<String>, expected_old: String, new_value: String,
        expected_gen: u64, committed_gen: u64,
    },
    CellMoveCommit { from_cell: u64, to_cell: u64, old_dir_epoch: u64, new_dir_epoch: u64 },
}

#[derive(Clone, Debug)]
struct RangeOp { op_id: u64, invoke_tick: u64, return_tick: u64, outcome: Outcome, payload: OpPayload }

#[derive(Clone, Debug, Eq, PartialEq)]
struct LinearState {
    owner_cell: u64, dir_epoch: u64,
    cell_auth_epoch: BTreeMap<u64, u64>,
    refs: BTreeMap<String, (String, u64)>,
    idem_committed: BTreeMap<String, (String, u64)>,
}

impl Hash for LinearState {
    fn hash<H: Hasher>(&self, h: &mut H) {
        self.owner_cell.hash(h); self.dir_epoch.hash(h);
        for kv in &self.cell_auth_epoch { kv.hash(h); }
        for kv in &self.refs { kv.hash(h); }
        for kv in &self.idem_committed { kv.hash(h); }
    }
}

impl LinearState {
    fn try_apply(&self, op: &RangeOp) -> Option<(Self, bool)> {
        let mut next = self.clone();
        match &op.payload {
            OpPayload::ReadRef { cell_id, dir_epoch, auth_epoch, ref_name, observed_value, observed_gen } => {
                if *cell_id != next.owner_cell || *dir_epoch != next.dir_epoch { return None; }
                if *auth_epoch < *next.cell_auth_epoch.get(cell_id).unwrap_or(&0) { return None; }
                next.cell_auth_epoch.insert(*cell_id, *auth_epoch);
                let (cv, cg) = next.refs.get(ref_name).cloned().unwrap_or_else(|| ("init".into(), 0));
                (cv == *observed_value && cg == *observed_gen).then_some((next, false))
            }
            OpPayload::CertifiedRootTxn {
                cell_id, dir_epoch, auth_epoch, idem_key, request_digest, ref_name, ref_name_2,
                expected_old, new_value, expected_gen, committed_gen,
            } => {
                if *cell_id != next.owner_cell || *dir_epoch != next.dir_epoch { return None; }
                if *auth_epoch < *next.cell_auth_epoch.get(cell_id).unwrap_or(&0) { return None; }
                next.cell_auth_epoch.insert(*cell_id, *auth_epoch);
                if let Some((pd, pg)) = next.idem_committed.get(idem_key) {
                    if pd != request_digest || (op.outcome == Outcome::Ok && *committed_gen != *pg) { return None; }
                    return Some((next, true));
                }
                let (cv, cg) = next.refs.get(ref_name).cloned().unwrap_or_else(|| ("init".into(), 0));
                if cv != *expected_old || cg != *expected_gen { return None; }
                let ng = cg + 1;
                if op.outcome == Outcome::Ok && *committed_gen != ng { return None; }
                next.refs.insert(ref_name.clone(), (new_value.clone(), ng));
                if let Some(r2) = ref_name_2 { next.refs.insert(r2.clone(), (new_value.clone(), ng)); }
                next.idem_committed.insert(idem_key.clone(), (request_digest.clone(), ng));
                Some((next, false))
            }
            OpPayload::CellMoveCommit { from_cell, to_cell, old_dir_epoch, new_dir_epoch } => {
                if next.owner_cell != *from_cell || next.dir_epoch != *old_dir_epoch { return None; }
                next.owner_cell = *to_cell; next.dir_epoch = *new_dir_epoch;
                Some((next, false))
            }
        }
    }
}

fn search_linearization(
    ops: &[RangeOp], req_mask: u64, done_mask: u64, state: &LinearState, memo: &mut HashSet<(u64, u64)>, dedup: u64,
) -> Option<(u64, u64)> {
    if (done_mask & req_mask) == req_mask { return Some((done_mask.count_ones() as u64, dedup)); }
    let mut h = std::collections::hash_map::DefaultHasher::new();
    state.hash(&mut h);
    if !memo.insert((done_mask, h.finish())) { return None; }

    let mut min_ret = u64::MAX;
    for (i, op) in ops.iter().enumerate() {
        let bit = 1u64 << i;
        if (done_mask & bit) == 0 && (req_mask & bit) != 0 { min_ret = min_ret.min(op.return_tick); }
    }
    for (i, op) in ops.iter().enumerate() {
        let bit = 1u64 << i;
        if (done_mask & bit) != 0 || op.invoke_tick > min_ret { continue; }
        if let Some((ns, wd)) = state.try_apply(op) {
            if let Some(res) = search_linearization(ops, req_mask, done_mask | bit, &ns, memo, dedup + u64::from(wd)) {
                return Some(res);
            }
        }
    }
    None
}

pub fn check_w6_ndjson_reader<R: Read>(reader: R) -> Result<W6LinearizabilityReport, String> {
    let mut raw = String::new();
    reader.take((MAX_HISTORY_BYTES as u64) + 1).read_to_string(&mut raw).map_err(|e| format!("read: {e}"))?;
    if raw.len() > MAX_HISTORY_BYTES { return Err("history exceeds 16 MiB".into()); }

    let (mut seen_ids, mut committed_plans) = (BTreeSet::new(), BTreeSet::new());
    let (mut by_range, mut idem_ok): (BTreeMap<String, Vec<RangeOp>>, BTreeMap<String, String>) = (BTreeMap::new(), BTreeMap::new());
    let (mut moves, mut rejected, mut retires, mut parsed) = (0u64, 0u64, 0u64, 0u64);

    for (li, line) in BufReader::new(raw.as_bytes()).lines().enumerate() {
        let ln = li + 1;
        let line = line.map_err(|e| format!("line {ln}: {e}"))?;
        let t = line.trim();
        if t.is_empty() { continue; }
        let obj = JParser::parse_obj(t).map_err(|e| format!("line {ln}: {e}"))?;
        if req_str(&obj, "schema")? != W6_LINEARIZABILITY_SCHEMA_V1 { return Err(format!("line {ln}: bad schema")); }
        let op_id = req_u64(&obj, "op_id")?;
        if op_id == 0 || !seen_ids.insert(op_id) { return Err(format!("line {ln}: duplicate/zero op_id {op_id}")); }
        let (inv_t, ret_t) = (req_u64(&obj, "invoke_tick")?, req_u64(&obj, "return_tick")?);
        if ret_t < inv_t { return Err(format!("line {ln}: return_tick < invoke_tick")); }
        let outcome = Outcome::parse(req_str(&obj, "outcome")?)?;
        parsed += 1;

        match req_str(&obj, "kind")? {
            "read_ref" => {
                if outcome == Outcome::Rejected { rejected += 1; continue; }
                by_range.entry(req_str(&obj, "range_id")?.into()).or_default().push(RangeOp {
                    op_id, invoke_tick: inv_t, return_tick: ret_t, outcome,
                    payload: OpPayload::ReadRef {
                        cell_id: req_u64(&obj, "cell_id")?, dir_epoch: req_u64(&obj, "directory_epoch")?,
                        auth_epoch: req_u64(&obj, "authority_epoch")?, ref_name: req_str(&obj, "ref_name")?.into(),
                        observed_value: req_str(&obj, "observed_value")?.into(), observed_gen: req_u64(&obj, "observed_gen")?,
                    },
                });
            }
            "certified_root_txn" => {
                let (q, v, applied) = (req_u64(&obj, "voter_quorum")?, req_u64(&obj, "voters_total")?, req_u64(&obj, "applied_refs_count")?);
                let (idem, dig, ref2) = (req_str(&obj, "idem_key")?.to_string(), req_str(&obj, "request_digest")?.to_string(), opt_str(&obj, "ref_name_2")?.map(str::to_string));
                let exp_batch = if ref2.is_some() { 2 } else { 1 };
                if outcome == Outcome::Ok {
                    if v == 0 || q * 2 <= v { return Err(format!("line {ln}: op {op_id} without majority quorum ({q}/{v})")); }
                    if applied != exp_batch { return Err(format!("line {ln}: op {op_id} partial multi-ref batch ({applied}/{exp_batch})")); }
                    if idem_ok.get(&idem).is_some_and(|p| p != &dig) { return Err(format!("line {ln}: op {op_id} 5-key IDEMPOTENCY_PAYLOAD_MISMATCH for `{idem}`")); }
                    idem_ok.insert(idem.clone(), dig.clone());
                } else if outcome == Outcome::Rejected {
                    if applied != 0 { return Err(format!("line {ln}: rejected op {op_id} mutated {applied} refs")); }
                    rejected += 1; continue;
                }
                by_range.entry(req_str(&obj, "range_id")?.into()).or_default().push(RangeOp {
                    op_id, invoke_tick: inv_t, return_tick: ret_t, outcome,
                    payload: OpPayload::CertifiedRootTxn {
                        cell_id: req_u64(&obj, "cell_id")?, dir_epoch: req_u64(&obj, "directory_epoch")?, auth_epoch: req_u64(&obj, "authority_epoch")?,
                        idem_key: idem, request_digest: dig, ref_name: req_str(&obj, "ref_name")?.into(), ref_name_2: ref2,
                        expected_old: req_str(&obj, "expected_old")?.into(), new_value: req_str(&obj, "new_value")?.into(),
                        expected_gen: req_u64(&obj, "expected_gen")?, committed_gen: req_u64(&obj, "committed_gen")?,
                    },
                });
            }
            "cell_move_commit" => {
                if outcome == Outcome::Rejected { rejected += 1; continue; }
                let (fc, tc, oe, ne, ph) = (req_u64(&obj, "from_cell")?, req_u64(&obj, "to_cell")?, req_u64(&obj, "old_dir_epoch")?, req_u64(&obj, "new_dir_epoch")?, req_u64(&obj, "hfpt_phase")?);
                if fc == tc || ne != oe + 1 || ph != 5 || !req_bool(&obj, "dest_ready_cert")? || req_bool(&obj, "source_retired")? {
                    return Err(format!("line {ln}: invalid HFPT 0x0323 cell_move_commit"));
                }
                committed_plans.insert(req_str(&obj, "plan_id")?.to_string());
                moves += 1;
                by_range.entry(req_str(&obj, "range_id")?.into()).or_default().push(RangeOp {
                    op_id, invoke_tick: inv_t, return_tick: ret_t, outcome,
                    payload: OpPayload::CellMoveCommit { from_cell: fc, to_cell: tc, old_dir_epoch: oe, new_dir_epoch: ne },
                });
            }
            "hfpt_retire" => {
                if outcome == Outcome::Rejected { rejected += 1; continue; }
                let (plan, ph, rdrs) = (req_str(&obj, "plan_id")?, req_u64(&obj, "hfpt_phase")?, req_u64(&obj, "active_source_readers")?);
                if ph != 7 || rdrs != 0 || !committed_plans.contains(plan) {
                    return Err(format!("line {ln}: premature HFPT source retirement on `{plan}`"));
                }
                retires += 1;
            }
            other => return Err(format!("line {ln}: unknown kind `{other}`")),
        }
    }
    if parsed == 0 { return Err("empty Wave-6 linearizability history".into()); }

    let (mut total_lin, mut total_dedup) = (0u64, 0u64);
    for (range_id, ops) in &by_range {
        if ops.len() > MAX_OPS_PER_RANGE { return Err(format!("range `{range_id}` exceeds cap")); }
        let req_mask: u64 = ops.iter().enumerate().filter(|(_, o)| o.outcome == Outcome::Ok).fold(0, |a, (i, _)| a | (1u64 << i));
        let init = LinearState { owner_cell: 0, dir_epoch: 1, cell_auth_epoch: BTreeMap::new(), refs: BTreeMap::new(), idem_committed: BTreeMap::new() };
        let mut memo = HashSet::new();
        let Some((lc, dc)) = search_linearization(ops, req_mask, 0, &init, &mut memo, 0) else {
            let ids: Vec<u64> = ops.iter().map(|o| o.op_id).collect();
            return Err(format!("non-linearizable Wave-6 history on `{range_id}` across ops {ids:?}"));
        };
        total_lin += lc; total_dedup += dc;
    }
    Ok(W6LinearizabilityReport {
        records_parsed: parsed, ranges_verified: by_range.len() as u64, linearized_ops: total_lin,
        cell_moves_verified: moves, dedup_retries_verified: total_dedup,
        rejected_ops_verified: rejected, hfpt_retires_verified: retires,
    })
}

pub fn check_w6_ndjson_file(path: &Path) -> Result<W6LinearizabilityReport, String> {
    check_w6_ndjson_reader(File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?)
}
