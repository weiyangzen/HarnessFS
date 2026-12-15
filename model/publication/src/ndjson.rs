use std::collections::BTreeMap;
use std::fmt;

use crate::{ControlAuthority, ModelError, PublicationConfig, PublicationModel, WriteAuthority};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NdjsonError {
    pub line: usize,
    pub message: String,
}
impl NdjsonError {
    pub fn new(line: usize, m: impl Into<String>) -> Self { Self { line, message: m.into() } }
}
impl fmt::Display for NdjsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "line {} [publication]: {}", self.line, self.message) }
}
impl std::error::Error for NdjsonError {}

#[derive(Clone, Debug, Eq, PartialEq)]
enum JsonVal { Null, Bool(bool), Uint(u64), Str(String), Arr(Vec<JsonVal>), Obj(BTreeMap<String, JsonVal>) }

struct Parser<'a> { b: &'a [u8], p: usize, line: usize }
impl<'a> Parser<'a> {
    fn new(line: usize, s: &'a str) -> Self { Self { b: s.as_bytes(), p: 0, line } }
    fn err(&self, m: impl Into<String>) -> NdjsonError { NdjsonError::new(self.line, m) }
    fn ws(&mut self) { while self.p < self.b.len() && matches!(self.b[self.p], b' ' | b'\t' | b'\r' | b'\n') { self.p += 1; } }
    fn peek(&mut self) -> Option<u8> { self.ws(); self.b.get(self.p).copied() }
    fn parse_obj(&mut self) -> Result<BTreeMap<String, JsonVal>, NdjsonError> {
        let v = self.val(0)?;
        self.ws();
        if self.p != self.b.len() { return Err(self.err("trailing tokens")); }
        match v { JsonVal::Obj(m) => Ok(m), _ => Err(self.err("expected object")) }
    }
    fn val(&mut self, d: usize) -> Result<JsonVal, NdjsonError> {
        if d > 64 { return Err(self.err("nesting")); }
        match self.peek().ok_or_else(|| self.err("EOF"))? {
            b'{' => {
                self.p += 1;
                let mut m = BTreeMap::new();
                if self.peek() == Some(b'}') { self.p += 1; return Ok(JsonVal::Obj(m)); }
                loop {
                    let k = self.str()?;
                    if self.peek() != Some(b':') { return Err(self.err("':'")); }
                    self.p += 1;
                    let v = self.val(d + 1)?;
                    if m.insert(k, v).is_some() { return Err(self.err("dup key")); }
                    match self.peek() { Some(b',') => self.p += 1, Some(b'}') => { self.p += 1; return Ok(JsonVal::Obj(m)); } _ => return Err(self.err("',' or '}'")) }
                }
            }
            b'[' => {
                self.p += 1;
                let mut a = Vec::new();
                if self.peek() == Some(b']') { self.p += 1; return Ok(JsonVal::Arr(a)); }
                loop {
                    a.push(self.val(d + 1)?);
                    match self.peek() { Some(b',') => self.p += 1, Some(b']') => { self.p += 1; return Ok(JsonVal::Arr(a)); } _ => return Err(self.err("',' or ']'")) }
                }
            }
            b'"' => self.str().map(JsonVal::Str),
            b't' if self.b[self.p..].starts_with(b"true") => { self.p += 4; Ok(JsonVal::Bool(true)) }
            b'f' if self.b[self.p..].starts_with(b"false") => { self.p += 5; Ok(JsonVal::Bool(false)) }
            b'n' if self.b[self.p..].starts_with(b"null") => { self.p += 4; Ok(JsonVal::Null) }
            b'0'..=b'9' => {
                let s = self.p;
                while self.p < self.b.len() && self.b[self.p].is_ascii_digit() { self.p += 1; }
                if matches!(self.b.get(self.p), Some(b'.' | b'e' | b'E')) { return Err(self.err("float")); }
                let st = std::str::from_utf8(&self.b[s..self.p]).map_err(|_| self.err("utf8"))?;
                Ok(JsonVal::Uint(st.parse().map_err(|_| self.err("u64"))?))
            }
            _ => Err(self.err("bad token")),
        }
    }
    fn hex4(&mut self) -> Result<u16, NdjsonError> {
        if self.p + 4 > self.b.len() { return Err(self.err("short \\u")); }
        let s = std::str::from_utf8(&self.b[self.p..self.p + 4]).map_err(|_| self.err("bad \\u"))?;
        let v = u16::from_str_radix(s, 16).map_err(|_| self.err("bad \\u hex"))?;
        self.p += 4;
        Ok(v)
    }
    fn str(&mut self) -> Result<String, NdjsonError> {
        if self.peek() != Some(b'"') { return Err(self.err("expected '\"'")); }
        self.p += 1;
        let mut out = String::new();
        let mut seg_start = self.p;
        while self.p < self.b.len() {
            let c = self.b[self.p];
            if c == b'"' {
                out.push_str(std::str::from_utf8(&self.b[seg_start..self.p]).map_err(|_| self.err("utf8"))?);
                self.p += 1;
                return Ok(out);
            }
            if c < 0x20 { return Err(self.err("ctrl")); }
            if c == b'\\' {
                out.push_str(std::str::from_utf8(&self.b[seg_start..self.p]).map_err(|_| self.err("utf8"))?);
                self.p += 1;
                let e = *self.b.get(self.p).ok_or_else(|| self.err("eof"))?;
                self.p += 1;
                match e {
                    b'"' => out.push('"'), b'\\' => out.push('\\'), b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'), b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'), b'r' => out.push('\r'), b't' => out.push('\t'),
                    b'u' => {
                        let u1 = self.hex4()?;
                        let ch = if (0xD800..=0xDBFF).contains(&u1) {
                            if self.b.get(self.p..self.p + 2) != Some(b"\\u") { return Err(self.err("lone surrogate")); }
                            self.p += 2;
                            let u2 = self.hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&u2) { return Err(self.err("bad surrogate")); }
                            char::from_u32(0x10000 + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00))).ok_or_else(|| self.err("bad scalar"))?
                        } else if (0xDC00..=0xDFFF).contains(&u1) {
                            return Err(self.err("lone surrogate"));
                        } else {
                            char::from_u32(u1 as u32).ok_or_else(|| self.err("bad scalar"))?
                        };
                        out.push(ch);
                    }
                    _ => return Err(self.err("esc")),
                }
                seg_start = self.p;
            } else {
                self.p += 1;
            }
        }
        Err(self.err("unterminated"))
    }
}

fn req_str<'a>(l: usize, m: &'a BTreeMap<String, JsonVal>, k: &str) -> Result<&'a str, NdjsonError> {
    match m.get(k) { Some(JsonVal::Str(s)) => Ok(s.as_str()), _ => Err(NdjsonError::new(l, format!("missing str {k:?}"))) }
}
fn req_u64(l: usize, m: &BTreeMap<String, JsonVal>, k: &str) -> Result<u64, NdjsonError> {
    match m.get(k) {
        Some(JsonVal::Uint(v)) => Ok(*v),
        Some(JsonVal::Str(s)) => s.parse().map_err(|_| NdjsonError::new(l, "bad u64")),
        _ => Err(NdjsonError::new(l, format!("missing u64 {k:?}"))),
    }
}
fn req_u64_arr(l: usize, m: &BTreeMap<String, JsonVal>, k: &str) -> Result<Vec<u64>, NdjsonError> {
    match m.get(k) {
        Some(JsonVal::Arr(a)) => a.iter().map(|v| match v { JsonVal::Uint(n) => Ok(*n), _ => Err(NdjsonError::new(l, "non-u64")) }).collect(),
        _ => Err(NdjsonError::new(l, format!("missing array {k:?}"))),
    }
}
fn decode_hex(l: usize, hex: &str) -> Result<Vec<u8>, NdjsonError> {
    if !hex.is_ascii() || hex.len() % 2 != 0 { return Err(NdjsonError::new(l, "bad hex")); }
    hex.as_bytes()
        .chunks_exact(2)
        .map(|c| {
            let s = std::str::from_utf8(c).map_err(|_| NdjsonError::new(l, "bad hex"))?;
            u8::from_str_radix(s, 16).map_err(|_| NdjsonError::new(l, "bad hex"))
        })
        .collect()
}

#[derive(Clone, Debug)]
pub struct PublicationTraceAdapter {
    pub model: PublicationModel,
    pub events_applied: usize,
    pub rejections_verified: usize,
}

impl PublicationTraceAdapter {
    pub fn new(config: PublicationConfig) -> Result<Self, ModelError> {
        Ok(Self { model: PublicationModel::new(config)?, events_applied: 0, rejections_verified: 0 })
    }
    pub fn apply_line(&mut self, line: usize, text: &str) -> Result<(), NdjsonError> {
        let obj = Parser::new(line, text).parse_obj()?;
        if req_str(line, &obj, "domain")? != "publication" {
            return Err(NdjsonError::new(line, "expected domain 'publication'"));
        }
        let op = req_str(line, &obj, "op")?;
        let expect = req_str(line, &obj, "expect")?;
        let pre = self.model.canonical_bytes();
        let ctrl = |obj: &BTreeMap<String, JsonVal>| -> Result<ControlAuthority, NdjsonError> {
            Ok(ControlAuthority { cluster_epoch: req_u64(line, obj, "cluster_epoch")?, term: req_u64(line, obj, "term")? })
        };
        let res: Result<(), ModelError> = match op {
            "stage" => self.model.stage(req_u64(line, &obj, "inode")?, decode_hex(line, req_str(line, &obj, "manifest_hex")?)?, req_u64_arr(line, &obj, "domains")?).map(|_| ()),
            "record_receipt" => self.model.record_receipt(req_u64(line, &obj, "stage")?, req_u64(line, &obj, "domain_id")?).map(|_| ()),
            "discard_stage" => self.model.discard_stage(req_u64(line, &obj, "stage")?).map(|_| ()),
            "acquire_write" => self.model.acquire_write(req_u64(line, &obj, "inode")?).map(|_| ()),
            "elect" => self.model.elect(req_u64(line, &obj, "proposed")?),
            "recover" => self.model.recover(req_u64(line, &obj, "proposed")?),
            "publish" => self.model.publish(
                req_u64(line, &obj, "stage")?, req_u64(line, &obj, "expected_gen")?,
                WriteAuthority { cluster_epoch: req_u64(line, &obj, "cluster_epoch")?, term: req_u64(line, &obj, "term")?, inode: req_u64(line, &obj, "inode")?, write_epoch: req_u64(line, &obj, "write_epoch")? },
            ).map(|_| ()),
            "create_snapshot" => self.model.create_snapshot().map(|_| ()),
            "delete_snapshot" => self.model.delete_snapshot(req_u64(line, &obj, "snapshot_id")?, ctrl(&obj)?).map(|_| ()),
            "open" => self.model.open(req_u64(line, &obj, "inode")?).map(|_| ()),
            "close" => self.model.close(req_u64(line, &obj, "open_pin_id")?).map(|_| ()),
            "tombstone" => self.model.tombstone(req_u64(line, &obj, "inode")?, req_u64(line, &obj, "data_gen")?, ctrl(&obj)?).map(|_| ()),
            "advance_sequence" => self.model.advance_sequence(req_u64(line, &obj, "proposed")?, ctrl(&obj)?),
            "commit_delete_intent" => self.model.commit_delete_intent(req_u64(line, &obj, "inode")?, req_u64(line, &obj, "data_gen")?, req_u64(line, &obj, "tombstone_seq")?, ctrl(&obj)?).map(|_| ()),
            "apply_delete_intent" => self.model.apply_delete_intent(req_u64(line, &obj, "intent_id")?, ctrl(&obj)?).map(|_| ()),
            other => return Err(NdjsonError::new(line, format!("unknown op {other:?}"))),
        };
        match (res, expect) {
            (Ok(()), "ok") => { self.events_applied += 1; Ok(()) }
            (Err(err), _) => {
                if self.model.canonical_bytes() != pre { return Err(NdjsonError::new(line, "model mutated on error")); }
                let ok = matches!(
                    (&err, expect),
                    (ModelError::IncompleteProtection { .. }, "err:IncompleteProtection")
                        | (ModelError::StaleTerm { .. }, "err:StaleTerm")
                        | (ModelError::StaleClusterEpoch { .. }, "err:StaleClusterEpoch")
                        | (ModelError::StaleWriteEpoch { .. }, "err:StaleWriteEpoch")
                        | (ModelError::GenerationPinned { .. }, "err:GenerationPinned")
                        | (ModelError::GraceNotElapsed { .. }, "err:GraceNotElapsed")
                        | (ModelError::CurrentGeneration { .. }, "err:CurrentGeneration")
                        | (ModelError::GenerationConflict { .. }, "err:GenerationConflict")
                );
                if ok { self.rejections_verified += 1; Ok(()) } else { Err(NdjsonError::new(line, format!("expect={expect:?} mismatched {err}"))) }
            }
            (Ok(()), _) => Err(NdjsonError::new(line, format!("expected {expect:?}, got Ok"))),
        }
    }
}
