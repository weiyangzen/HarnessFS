use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;

use crate::CheckError;

pub const CLIENT_HISTORY_SCHEMA_V1: &str = "harnessfs.client_history.v1";
const MAX_NDJSON_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
enum JsonVal {
    Bool(bool),
    Uint(u64),
    Str(String),
    Obj(BTreeMap<String, JsonVal>),
}

struct JsonParser<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> JsonParser<'a> {
    fn new(s: &'a str) -> Self { Self { b: s.as_bytes(), p: 0 } }
    fn ws(&mut self) {
        while self.p < self.b.len() && matches!(self.b[self.p], b' ' | b'\t' | b'\r' | b'\n') {
            self.p += 1;
        }
    }
    fn peek(&mut self) -> Option<u8> { self.ws(); self.b.get(self.p).copied() }
    fn parse_obj_line(&mut self) -> Result<BTreeMap<String, JsonVal>, CheckError> {
        let v = self.val(0)?;
        self.ws();
        if self.p != self.b.len() { return Err(CheckError::new("trailing JSON tokens")); }
        match v { JsonVal::Obj(m) => Ok(m), _ => Err(CheckError::new("expected JSON object")) }
    }
    fn val(&mut self, d: usize) -> Result<JsonVal, CheckError> {
        if d > 32 { return Err(CheckError::new("JSON nesting exceeded")); }
        match self.peek().ok_or_else(|| CheckError::new("unexpected EOF"))? {
            b'{' => self.obj(d + 1),
            b'"' => self.str().map(JsonVal::Str),
            b't' if self.b[self.p..].starts_with(b"true") => { self.p += 4; Ok(JsonVal::Bool(true)) }
            b'f' if self.b[self.p..].starts_with(b"false") => { self.p += 5; Ok(JsonVal::Bool(false)) }
            b'0'..=b'9' => self.uint().map(JsonVal::Uint),
            x => Err(CheckError::new(format!("unexpected JSON byte 0x{x:02x}"))),
        }
    }
    fn uint(&mut self) -> Result<u64, CheckError> {
        let start = self.p;
        if self.b[self.p] == b'0' {
            self.p += 1;
            if matches!(self.b.get(self.p), Some(b'0'..=b'9' | b'.' | b'e' | b'E')) {
                return Err(CheckError::new("leading zero or float forbidden"));
            }
            return Ok(0);
        }
        while self.p < self.b.len() && self.b[self.p].is_ascii_digit() { self.p += 1; }
        if matches!(self.b.get(self.p), Some(b'.' | b'e' | b'E')) {
            return Err(CheckError::new("floats forbidden"));
        }
        std::str::from_utf8(&self.b[start..self.p]).map_err(|_| CheckError::new("utf8"))?.parse::<u64>()
            .map_err(|_| CheckError::new("u64 overflow"))
    }
    fn hex4(&mut self) -> Result<u16, CheckError> {
        if self.p + 4 > self.b.len() { return Err(CheckError::new("short \\u escape")); }
        let s = std::str::from_utf8(&self.b[self.p..self.p + 4]).map_err(|_| CheckError::new("bad \\u escape"))?;
        let v = u16::from_str_radix(s, 16).map_err(|_| CheckError::new("bad \\u hex"))?;
        self.p += 4;
        Ok(v)
    }
    fn str(&mut self) -> Result<String, CheckError> {
        if self.b.get(self.p) != Some(&b'"') { return Err(CheckError::new("expected '\"'")); }
        self.p += 1;
        let mut out = String::new();
        let mut seg_start = self.p;
        while self.p < self.b.len() {
            let c = self.b[self.p];
            if c == b'"' {
                out.push_str(std::str::from_utf8(&self.b[seg_start..self.p]).map_err(|_| CheckError::new("utf8"))?);
                self.p += 1;
                return Ok(out);
            }
            if c < 0x20 { return Err(CheckError::new("unescaped control char")); }
            if c == b'\\' {
                out.push_str(std::str::from_utf8(&self.b[seg_start..self.p]).map_err(|_| CheckError::new("utf8"))?);
                self.p += 1;
                let e = *self.b.get(self.p).ok_or_else(|| CheckError::new("unterminated escape"))?;
                self.p += 1;
                match e {
                    b'"' => out.push('"'), b'\\' => out.push('\\'), b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'), b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'), b'r' => out.push('\r'), b't' => out.push('\t'),
                    b'u' => {
                        let u1 = self.hex4()?;
                        let ch = if (0xD800..=0xDBFF).contains(&u1) {
                            if self.b.get(self.p..self.p + 2) != Some(b"\\u") { return Err(CheckError::new("lone surrogate")); }
                            self.p += 2;
                            let u2 = self.hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&u2) { return Err(CheckError::new("bad surrogate")); }
                            char::from_u32(0x10000 + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00))).ok_or_else(|| CheckError::new("bad scalar"))?
                        } else if (0xDC00..=0xDFFF).contains(&u1) {
                            return Err(CheckError::new("lone surrogate"));
                        } else {
                            char::from_u32(u1 as u32).ok_or_else(|| CheckError::new("bad scalar"))?
                        };
                        out.push(ch);
                    }
                    _ => return Err(CheckError::new("unknown escape")),
                }
                seg_start = self.p;
            } else {
                self.p += 1;
            }
        }
        Err(CheckError::new("unterminated string"))
    }
    fn obj(&mut self, d: usize) -> Result<JsonVal, CheckError> {
        self.p += 1;
        let mut m = BTreeMap::new();
        if self.peek() == Some(b'}') { self.p += 1; return Ok(JsonVal::Obj(m)); }
        loop {
            if self.peek() != Some(b'"') { return Err(CheckError::new("expected key")); }
            let k = self.str()?;
            if self.peek() != Some(b':') { return Err(CheckError::new("expected ':'")); }
            self.p += 1;
            let v = self.val(d)?;
            if m.insert(k.clone(), v).is_some() {
                return Err(CheckError::new(format!("duplicate JSON key {k:?}")));
            }
            match self.peek() {
                Some(b',') => self.p += 1,
                Some(b'}') => { self.p += 1; return Ok(JsonVal::Obj(m)); }
                _ => return Err(CheckError::new("expected ',' or '}'")),
            }
        }
    }
}

fn req_str<'a>(m: &'a BTreeMap<String, JsonVal>, k: &str) -> Result<&'a str, CheckError> {
    match m.get(k) { Some(JsonVal::Str(s)) => Ok(s.as_str()), _ => Err(CheckError::new(format!("missing str {k:?}"))) }
}
fn req_u64(m: &BTreeMap<String, JsonVal>, k: &str) -> Result<u64, CheckError> {
    match m.get(k) { Some(JsonVal::Uint(v)) => Ok(*v), _ => Err(CheckError::new(format!("missing u64 {k:?}"))) }
}
fn req_bool(m: &BTreeMap<String, JsonVal>, k: &str) -> Result<bool, CheckError> {
    match m.get(k) { Some(JsonVal::Bool(b)) => Ok(*b), _ => Err(CheckError::new(format!("missing bool {k:?}"))) }
}
fn valid_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) && s.bytes().any(|b| b != b'0')
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OpKind { Put, Get, Cas, Delete, Mkdir, Publish }
impl OpKind {
    fn parse(s: &str) -> Result<Self, CheckError> {
        match s {
            "put" => Ok(Self::Put), "get" => Ok(Self::Get), "cas" => Ok(Self::Cas),
            "delete" => Ok(Self::Delete), "mkdir" => Ok(Self::Mkdir), "publish" => Ok(Self::Publish),
            _ => Err(CheckError::new(format!("unknown op {s:?}"))),
        }
    }
    fn mutating(self) -> bool { self != Self::Get }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OpStatus { Ok, Dedup, ReplyLost, ErrStaleEpoch, ErrStaleTerm, ErrMinority, ErrStopped, ErrCallback, ErrConflict, ErrIo }
impl OpStatus {
    fn parse(s: &str) -> Result<Self, CheckError> {
        match s {
            "ok" => Ok(Self::Ok), "dedup" => Ok(Self::Dedup), "reply_lost" => Ok(Self::ReplyLost),
            "err_stale_epoch" => Ok(Self::ErrStaleEpoch), "err_stale_term" => Ok(Self::ErrStaleTerm),
            "err_minority" => Ok(Self::ErrMinority), "err_stopped" => Ok(Self::ErrStopped),
            "err_callback" => Ok(Self::ErrCallback), "err_conflict" => Ok(Self::ErrConflict),
            "err_io" => Ok(Self::ErrIo),
            _ => Err(CheckError::new(format!("unknown status {s:?}"))),
        }
    }
}

#[derive(Clone, Debug)]
struct PendingInvoke {
    client: u64, req_seq: u64, op: OpKind, key: String, value: String, expected: String, node: u64, tick: u64,
}
#[derive(Clone, Debug)]
struct CompletedOp {
    op: OpKind, key: String, value: String, expected: String, status: OpStatus,
    ret_value: String, invoke_tick: u64, return_tick: u64, optional_commit: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NdjsonHistoryReport {
    pub records: usize,
    pub operations_checked: usize,
    pub epoch_fences: usize,
    pub faults_observed: usize,
    pub crashes_observed: usize,
    pub recoveries_observed: usize,
    pub deduplicated_retries: usize,
}

pub fn check_ndjson_file(path: &Path) -> Result<NdjsonHistoryReport, CheckError> {
    let bytes = std::fs::read(path).map_err(|e| CheckError::new(format!("read {}: {e}", path.display())))?;
    let text = std::str::from_utf8(&bytes).map_err(|e| CheckError::new(format!("non-UTF8: {e}")))?;
    check_ndjson_history(text)
}

pub fn check_ndjson_reader<R: Read>(mut reader: R) -> Result<NdjsonHistoryReport, CheckError> {
    let mut buf = Vec::new();
    reader.by_ref().take((MAX_NDJSON_BYTES + 1) as u64).read_to_end(&mut buf)
        .map_err(|e| CheckError::new(format!("read stream: {e}")))?;
    if buf.len() > MAX_NDJSON_BYTES { return Err(CheckError::new("NDJSON exceeds 16 MiB")); }
    let text = std::str::from_utf8(&buf).map_err(|e| CheckError::new(format!("non-UTF8: {e}")))?;
    check_ndjson_history(text)
}

pub fn check_ndjson_history(text: &str) -> Result<NdjsonHistoryReport, CheckError> {
    if text.len() > MAX_NDJSON_BYTES || text.is_empty() || !text.ends_with('\n') {
        return Err(CheckError::new("invalid NDJSON size or trailing newline"));
    }
    let (mut last_seq, mut fence) = (0u64, None::<(u64, u64)>);
    let mut last_lsn = BTreeMap::<(u64, u64), u64>::new();
    let mut pending = BTreeMap::<u64, PendingInvoke>::new();
    let mut seen_ops = BTreeSet::<u64>::new();
    let mut primary = BTreeMap::<(u64, u64), (OpKind, String, String, String, OpStatus, String)>::new();
    let mut completed = Vec::<CompletedOp>::new();
    let (mut records, mut epoch_fences, mut faults_observed, mut crashes_observed, mut recoveries_observed, mut deduplicated_retries) = (0, 0, 0, 0, 0, 0);

    for (idx, line) in text.lines().enumerate() {
        let ln = idx + 1;
        if line.is_empty() { return Err(CheckError::new(format!("line {ln}: blank line"))); }
        let obj = JsonParser::new(line).parse_obj_line().map_err(|e| CheckError::new(format!("line {ln}: {e}")))?;
        if req_str(&obj, "schema")? != CLIENT_HISTORY_SCHEMA_V1 {
            return Err(CheckError::new(format!("line {ln}: unexpected schema")));
        }
        let seq = req_u64(&obj, "seq")?;
        if seq <= last_seq { return Err(CheckError::new(format!("line {ln}: non-monotonic seq"))); }
        last_seq = seq;
        records += 1;

        match req_str(&obj, "kind")? {
            "invoke" => {
                let op_id = req_u64(&obj, "op_id")?;
                if !seen_ops.insert(op_id) { return Err(CheckError::new(format!("line {ln}: duplicate op_id"))); }
                let (client, req_seq) = (req_u64(&obj, "client")?, req_u64(&obj, "req_seq")?);
                if client == 0 || req_seq == 0 { return Err(CheckError::new(format!("line {ln}: zero client/req_seq"))); }
                let _ = (req_u64(&obj, "epoch")?, req_u64(&obj, "term")?);
                pending.insert(op_id, PendingInvoke {
                    client, req_seq, op: OpKind::parse(req_str(&obj, "op")?)?,
                    key: req_str(&obj, "key")?.to_string(), value: req_str(&obj, "value")?.to_string(),
                    expected: req_str(&obj, "expected")?.to_string(), node: req_u64(&obj, "node")?,
                    tick: req_u64(&obj, "tick")?,
                });
            }
            "return" => {
                let op_id = req_u64(&obj, "op_id")?;
                let inv = pending.remove(&op_id).ok_or_else(|| CheckError::new(format!("line {ln}: orphan return")))?;
                if (req_u64(&obj, "client")?, req_u64(&obj, "req_seq")?) != (inv.client, inv.req_seq) {
                    return Err(CheckError::new(format!("line {ln}: mismatched return client/req_seq")));
                }
                let status = OpStatus::parse(req_str(&obj, "status")?)?;
                let ret_value = req_str(&obj, "value")?.to_string();
                let (epoch, term, wal_lsn) = (req_u64(&obj, "epoch")?, req_u64(&obj, "term")?, req_u64(&obj, "wal_lsn")?);
                let digest = req_str(&obj, "receipt_digest")?;
                let _ = req_u64(&obj, "generation")?;
                let tick = req_u64(&obj, "tick")?;
                if tick < inv.tick { return Err(CheckError::new(format!("line {ln}: tick regressed"))); }
                if let Some((fe, ft)) = fence {
                    if matches!(status, OpStatus::Ok | OpStatus::ReplyLost) && inv.op.mutating() && (epoch, term) < (fe, ft) {
                        return Err(CheckError::new(format!("line {ln}: split-brain commit after epoch_fence")));
                    }
                }
                if matches!(status, OpStatus::Ok | OpStatus::ReplyLost) && inv.op.mutating() {
                    if !valid_hex64(digest) {
                        return Err(CheckError::new(format!("line {ln}: missing or invalid receipt_digest")));
                    }
                    if wal_lsn == 0 { return Err(CheckError::new(format!("line {ln}: zero wal_lsn"))); }
                    let slot = last_lsn.entry((inv.node, epoch)).or_insert(0);
                    if wal_lsn < *slot { return Err(CheckError::new(format!("line {ln}: wal_lsn regressed"))); }
                    *slot = wal_lsn;
                } else if !digest.is_empty() && !valid_hex64(digest) {
                    return Err(CheckError::new(format!("line {ln}: invalid receipt_digest")));
                }
                match status {
                    OpStatus::Ok | OpStatus::ReplyLost => {
                        if primary.insert((inv.client, inv.req_seq), (inv.op, inv.key.clone(), inv.value.clone(), inv.expected.clone(), status, ret_value.clone())).is_some() {
                            return Err(CheckError::new(format!("line {ln}: duplicate primary transition")));
                        }
                        completed.push(CompletedOp {
                            op: inv.op, key: inv.key, value: inv.value, expected: inv.expected, status,
                            ret_value, invoke_tick: inv.tick, return_tick: tick, optional_commit: false,
                        });
                    }
                    OpStatus::Dedup => {
                        let orig = primary.get(&(inv.client, inv.req_seq)).ok_or_else(|| CheckError::new(format!("line {ln}: dedup without primary")))?;
                        let exp_ret = if orig.0 == OpKind::Get { &orig.5 } else { &orig.2 };
                        if (orig.0, &orig.1, &orig.2, &orig.3) != (inv.op, &inv.key, &inv.value, &inv.expected) || &ret_value != exp_ret {
                            return Err(CheckError::new(format!("line {ln}: conflicting dedup")));
                        }
                        deduplicated_retries += 1;
                    }
                    _ => completed.push(CompletedOp {
                        op: inv.op, key: inv.key, value: inv.value, expected: inv.expected, status,
                        ret_value, invoke_tick: inv.tick, return_tick: tick, optional_commit: false,
                    }),
                }
            }
            "epoch_fence" => {
                let (e, t) = (req_u64(&obj, "epoch")?, req_u64(&obj, "term")?);
                let _ = (req_u64(&obj, "leader")?, req_u64(&obj, "quorum_mask")?, req_u64(&obj, "tick")?);
                if let Some(prev) = fence { if (e, t) <= prev { return Err(CheckError::new(format!("line {ln}: non-monotonic fence"))); } }
                fence = Some((e, t));
                epoch_fences += 1;
            }
            "fault" => {
                let _ = (req_str(&obj, "fault")?, req_str(&obj, "target")?, req_u64(&obj, "reachable_mask")?, req_u64(&obj, "epoch")?, req_u64(&obj, "term")?, req_u64(&obj, "tick")?);
                faults_observed += 1;
            }
            "crash" | "recover" => {
                let _ = (req_u64(&obj, "node")?, req_u64(&obj, "epoch")?, req_u64(&obj, "term")?, req_u64(&obj, "wal_lsn")?, req_bool(&obj, "clean")?, req_u64(&obj, "tick")?);
                if req_str(&obj, "kind")? == "crash" { crashes_observed += 1; } else { recoveries_observed += 1; }
            }
            other => return Err(CheckError::new(format!("line {ln}: unknown kind {other:?}"))),
        }
    }

    let max_tick = completed.iter().map(|o| o.return_tick).max().unwrap_or(0).saturating_add(1);
    let mut pending_keys = BTreeSet::<(u64, u64)>::new();
    for (op_id, inv) in pending {
        if primary.contains_key(&(inv.client, inv.req_seq)) || !pending_keys.insert((inv.client, inv.req_seq)) {
            return Err(CheckError::new(format!("op_id {op_id}: duplicate unreturned (client, req_seq)")));
        }
        if inv.op.mutating() {
            completed.push(CompletedOp {
                op: inv.op, key: inv.key, value: inv.value, expected: inv.expected, status: OpStatus::Ok,
                ret_value: String::new(), invoke_tick: inv.tick, return_tick: max_tick.max(inv.tick), optional_commit: true,
            });
        }
    }
    let mut by_key = BTreeMap::<String, Vec<CompletedOp>>::new();
    for op in completed { by_key.entry(op.key.clone()).or_default().push(op); }
    let mut operations_checked = 0;
    for (k, ops) in &by_key {
        operations_checked += ops.len();
        verify_key_linearizable(k, ops)?;
    }
    Ok(NdjsonHistoryReport {
        records, operations_checked, epoch_fences, faults_observed, crashes_observed, recoveries_observed, deduplicated_retries,
    })
}

fn verify_key_linearizable(key: &str, ops: &[CompletedOp]) -> Result<(), CheckError> {
    if ops.len() > 64 { return Err(CheckError::new(format!("key {key:?} exceeds 64 ops"))); }
    let mut preds = vec![0u64; ops.len()];
    for (r, c) in ops.iter().enumerate() {
        for (l, p) in ops.iter().enumerate() {
            if !p.optional_commit && p.return_tick < c.invoke_tick { preds[r] |= 1u64 << l; }
        }
    }
    let req_mask: u64 = ops.iter().enumerate().filter(|(_, o)| !o.optional_commit).fold(0u64, |a, (i, _)| a | (1u64 << i));
    let mut failed = BTreeSet::<(u64, Option<String>)>::new();
    fn dfs(ops: &[CompletedOp], preds: &[u64], req: u64, used: u64, st: &Option<String>, failed: &mut BTreeSet<(u64, Option<String>)>) -> bool {
        if (used & req) == req { return true; }
        let mk = (used, st.clone());
        if failed.contains(&mk) { return false; }
        for (i, op) in ops.iter().enumerate() {
            let bit = 1u64 << i;
            if used & bit != 0 || preds[i] & !used != 0 { continue; }
            if let Some(nxt) = step_op(op, st) {
                if dfs(ops, preds, req, used | bit, &nxt, failed) { return true; }
            }
        }
        failed.insert(mk);
        false
    }
    if !dfs(ops, &preds, req_mask, 0, &None, &mut failed) {
        return Err(CheckError::new(format!("key {key:?} not linearizable")));
    }
    Ok(())
}

fn step_op(op: &CompletedOp, st: &Option<String>) -> Option<Option<String>> {
    match op.status {
        OpStatus::Ok | OpStatus::ReplyLost => match op.op {
            OpKind::Get => (op.ret_value == st.as_deref().unwrap_or("")).then(|| st.clone()),
            OpKind::Put | OpKind::Publish | OpKind::Mkdir => {
                if op.status == OpStatus::Ok && !op.ret_value.is_empty() && op.ret_value != op.value { return None; }
                Some(Some(op.value.clone()))
            }
            OpKind::Delete => Some(None),
            OpKind::Cas => (st.as_deref().unwrap_or("") == op.expected).then(|| Some(op.value.clone())),
        },
        OpStatus::ErrConflict if op.op == OpKind::Cas => (st.as_deref().unwrap_or("") != op.expected).then(|| st.clone()),
        _ => Some(st.clone()),
    }
}
