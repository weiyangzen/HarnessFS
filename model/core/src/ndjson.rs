use std::collections::BTreeMap;
use std::fmt;

use crate::{
    ApplyError, Command, Kernel, KernelConfig, ReplayClockError, Request, ResponseStatus,
    StateError, Value,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NdjsonError {
    pub line: usize,
    pub domain: &'static str,
    pub message: String,
}

impl NdjsonError {
    pub fn new(line: usize, domain: &'static str, message: impl Into<String>) -> Self {
        Self { line, domain, message: message.into() }
    }
}

impl fmt::Display for NdjsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {} [{}]: {}", self.line, self.domain, self.message)
    }
}

impl std::error::Error for NdjsonError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

struct Parser<'a> {
    b: &'a [u8],
    p: usize,
    line: usize,
    domain: &'static str,
}

impl<'a> Parser<'a> {
    fn new(line: usize, domain: &'static str, s: &'a str) -> Self {
        Self { b: s.as_bytes(), p: 0, line, domain }
    }
    fn err(&self, m: impl Into<String>) -> NdjsonError { NdjsonError::new(self.line, self.domain, m) }
    fn ws(&mut self) {
        while self.p < self.b.len() && matches!(self.b[self.p], b' ' | b'\t' | b'\r' | b'\n') {
            self.p += 1;
        }
    }
    fn peek(&mut self) -> Option<u8> { self.ws(); self.b.get(self.p).copied() }
    fn parse_obj_line(&mut self) -> Result<BTreeMap<String, JsonValue>, NdjsonError> {
        let v = self.val(0)?;
        self.ws();
        if self.p != self.b.len() { return Err(self.err("trailing JSON tokens")); }
        match v { JsonValue::Object(m) => Ok(m), _ => Err(self.err("expected JSON object")) }
    }
    fn val(&mut self, d: usize) -> Result<JsonValue, NdjsonError> {
        if d > 64 { return Err(self.err("JSON nesting > 64")); }
        match self.peek().ok_or_else(|| self.err("unexpected EOF"))? {
            b'{' => self.obj(d + 1),
            b'[' => self.arr(d + 1),
            b'"' => self.str().map(JsonValue::Str),
            b't' if self.b[self.p..].starts_with(b"true") => { self.p += 4; Ok(JsonValue::Bool(true)) }
            b'f' if self.b[self.p..].starts_with(b"false") => { self.p += 5; Ok(JsonValue::Bool(false)) }
            b'n' if self.b[self.p..].starts_with(b"null") => { self.p += 4; Ok(JsonValue::Null) }
            b'-' | b'0'..=b'9' => self.num(),
            x => Err(self.err(format!("unexpected byte 0x{x:02x}"))),
        }
    }
    fn num(&mut self) -> Result<JsonValue, NdjsonError> {
        let start = self.p;
        let neg = self.b[self.p] == b'-';
        if neg { self.p += 1; }
        if self.p >= self.b.len() || !self.b[self.p].is_ascii_digit() { return Err(self.err("invalid number")); }
        if self.b[self.p] == b'0' {
            self.p += 1;
            if matches!(self.b.get(self.p), Some(b'0'..=b'9')) { return Err(self.err("leading zero")); }
        } else {
            while self.p < self.b.len() && self.b[self.p].is_ascii_digit() { self.p += 1; }
        }
        if matches!(self.b.get(self.p), Some(b'.' | b'e' | b'E')) { return Err(self.err("floats forbidden")); }
        let s = std::str::from_utf8(&self.b[start..self.p]).map_err(|_| self.err("utf8"))?;
        if neg {
            s.parse::<i64>().map(JsonValue::Int).map_err(|_| self.err("i64 range"))
        } else {
            s.parse::<u64>().map(JsonValue::Uint).map_err(|_| self.err("u64 range"))
        }
    }
    fn hex4(&mut self) -> Result<u16, NdjsonError> {
        if self.p + 4 > self.b.len() { return Err(self.err("short \\u escape")); }
        let s = std::str::from_utf8(&self.b[self.p..self.p + 4]).map_err(|_| self.err("bad \\u escape"))?;
        let v = u16::from_str_radix(s, 16).map_err(|_| self.err("bad \\u hex"))?;
        self.p += 4;
        Ok(v)
    }
    fn str(&mut self) -> Result<String, NdjsonError> {
        if self.b.get(self.p) != Some(&b'"') { return Err(self.err("expected '\"'")); }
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
            if c < 0x20 { return Err(self.err("unescaped control char")); }
            if c == b'\\' {
                out.push_str(std::str::from_utf8(&self.b[seg_start..self.p]).map_err(|_| self.err("utf8"))?);
                self.p += 1;
                let e = *self.b.get(self.p).ok_or_else(|| self.err("unterminated escape"))?;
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
                    _ => return Err(self.err("unknown escape")),
                }
                seg_start = self.p;
            } else {
                self.p += 1;
            }
        }
        Err(self.err("unterminated string"))
    }
    fn arr(&mut self, d: usize) -> Result<JsonValue, NdjsonError> {
        self.p += 1;
        let mut items = Vec::new();
        if self.peek() == Some(b']') { self.p += 1; return Ok(JsonValue::Array(items)); }
        loop {
            items.push(self.val(d)?);
            match self.peek() {
                Some(b',') => self.p += 1,
                Some(b']') => { self.p += 1; return Ok(JsonValue::Array(items)); }
                _ => return Err(self.err("expected ',' or ']'")),
            }
        }
    }
    fn obj(&mut self, d: usize) -> Result<JsonValue, NdjsonError> {
        self.p += 1;
        let mut m = BTreeMap::new();
        if self.peek() == Some(b'}') { self.p += 1; return Ok(JsonValue::Object(m)); }
        loop {
            if self.peek() != Some(b'"') { return Err(self.err("expected key")); }
            let k = self.str()?;
            if self.peek() != Some(b':') { return Err(self.err("expected ':'")); }
            self.p += 1;
            let v = self.val(d)?;
            if m.insert(k.clone(), v).is_some() { return Err(self.err(format!("duplicate key {k:?}"))); }
            match self.peek() {
                Some(b',') => self.p += 1,
                Some(b'}') => { self.p += 1; return Ok(JsonValue::Object(m)); }
                _ => return Err(self.err("expected ',' or '}'")),
            }
        }
    }
}

pub fn parse_json_object_line(line: usize, domain: &'static str, text: &str) -> Result<BTreeMap<String, JsonValue>, NdjsonError> {
    Parser::new(line, domain, text).parse_obj_line()
}
pub fn req_str<'a>(line: usize, d: &'static str, m: &'a BTreeMap<String, JsonValue>, k: &str) -> Result<&'a str, NdjsonError> {
    match m.get(k) { Some(JsonValue::Str(s)) => Ok(s.as_str()), _ => Err(NdjsonError::new(line, d, format!("missing str {k:?}"))) }
}
pub fn opt_str<'a>(line: usize, d: &'static str, m: &'a BTreeMap<String, JsonValue>, k: &str) -> Result<Option<&'a str>, NdjsonError> {
    match m.get(k) { None | Some(JsonValue::Null) => Ok(None), Some(JsonValue::Str(s)) => Ok(Some(s.as_str())), _ => Err(NdjsonError::new(line, d, format!("bad str {k:?}"))) }
}
pub fn req_u64(line: usize, d: &'static str, m: &BTreeMap<String, JsonValue>, k: &str) -> Result<u64, NdjsonError> {
    match m.get(k) {
        Some(JsonValue::Uint(v)) => Ok(*v),
        Some(JsonValue::Str(s)) => s.parse::<u64>().map_err(|_| NdjsonError::new(line, d, format!("bad u64 {k:?}"))),
        _ => Err(NdjsonError::new(line, d, format!("missing u64 {k:?}"))),
    }
}
pub fn opt_u64(line: usize, d: &'static str, m: &BTreeMap<String, JsonValue>, k: &str) -> Result<Option<u64>, NdjsonError> {
    match m.get(k) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Uint(v)) => Ok(Some(*v)),
        Some(JsonValue::Str(s)) => s.parse::<u64>().map(Some).map_err(|_| NdjsonError::new(line, d, format!("bad u64 {k:?}"))),
        _ => Err(NdjsonError::new(line, d, format!("bad u64 {k:?}"))),
    }
}
pub fn req_i64(line: usize, d: &'static str, m: &BTreeMap<String, JsonValue>, k: &str) -> Result<i64, NdjsonError> {
    match m.get(k) {
        Some(JsonValue::Int(v)) => Ok(*v),
        Some(JsonValue::Uint(v)) => i64::try_from(*v).map_err(|_| NdjsonError::new(line, d, "i64 overflow")),
        _ => Err(NdjsonError::new(line, d, format!("missing i64 {k:?}"))),
    }
}
pub fn opt_u32(line: usize, d: &'static str, m: &BTreeMap<String, JsonValue>, k: &str) -> Result<Option<u32>, NdjsonError> {
    match opt_u64(line, d, m, k)? {
        None => Ok(None),
        Some(v) => u32::try_from(v).map(Some).map_err(|_| NdjsonError::new(line, d, "u32 overflow")),
    }
}
pub fn req_bool(line: usize, d: &'static str, m: &BTreeMap<String, JsonValue>, k: &str) -> Result<bool, NdjsonError> {
    match m.get(k) { Some(JsonValue::Bool(b)) => Ok(*b), _ => Err(NdjsonError::new(line, d, format!("missing bool {k:?}"))) }
}
pub fn req_array<'a>(line: usize, d: &'static str, m: &'a BTreeMap<String, JsonValue>, k: &str) -> Result<&'a [JsonValue], NdjsonError> {
    match m.get(k) { Some(JsonValue::Array(a)) => Ok(a.as_slice()), _ => Err(NdjsonError::new(line, d, format!("missing array {k:?}"))) }
}
pub fn decode_hex_bytes(line: usize, d: &'static str, hex: &str) -> Result<Vec<u8>, NdjsonError> {
    if !hex.is_ascii() || hex.len() % 2 != 0 { return Err(NdjsonError::new(line, d, "bad hex length or non-ASCII")); }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let b = hex.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let s = std::str::from_utf8(&b[i..i + 2]).map_err(|_| NdjsonError::new(line, d, "hex utf8"))?;
        out.push(u8::from_str_radix(s, 16).map_err(|_| NdjsonError::new(line, d, "bad hex"))?);
    }
    Ok(out)
}
pub fn req_hex_bytes(line: usize, d: &'static str, m: &BTreeMap<String, JsonValue>, k: &str) -> Result<Vec<u8>, NdjsonError> {
    decode_hex_bytes(line, d, req_str(line, d, m, k)?)
}
pub fn req_identity(line: usize, d: &'static str, m: &BTreeMap<String, JsonValue>, k: &str) -> Result<crate::Identity, NdjsonError> {
    let arr: [u8; 16] = req_hex_bytes(line, d, m, k)?.try_into()
        .map_err(|_| NdjsonError::new(line, d, format!("identity {k:?} != 16 bytes")))?;
    Ok(crate::Identity::from_bytes(arr))
}

pub fn parse_typed_value(line: usize, d: &'static str, val: &JsonValue) -> Result<Value, NdjsonError> {
    let JsonValue::Object(m) = val else { return Err(NdjsonError::new(line, d, "expected value object")); };
    match req_str(line, d, m, "t")? {
        "null" => Ok(Value::Null),
        "bool" => Ok(Value::Bool(req_bool(line, d, m, "v")?)),
        "u64" => Ok(Value::Unsigned(req_u64(line, d, m, "v")?)),
        "i64" => Ok(Value::Signed(req_i64(line, d, m, "v")?)),
        "bytes" => Ok(Value::Bytes(req_hex_bytes(line, d, m, "v")?)),
        "text" => Ok(Value::Text(req_str(line, d, m, "v")?.to_string())),
        other => Err(NdjsonError::new(line, d, format!("unknown value tag {other:?}"))),
    }
}

pub fn parse_command_obj(line: usize, d: &'static str, m: &BTreeMap<String, JsonValue>) -> Result<Command, NdjsonError> {
    match req_str(line, d, m, "op")? {
        "get" => Ok(Command::Get { key: req_hex_bytes(line, d, m, "key_hex")? }),
        "put" => Ok(Command::Put {
            key: req_hex_bytes(line, d, m, "key_hex")?,
            value: parse_typed_value(line, d, m.get("val").ok_or_else(|| NdjsonError::new(line, d, "missing val"))?)?,
        }),
        "delete" => Ok(Command::Delete { key: req_hex_bytes(line, d, m, "key_hex")? }),
        "cas" => Ok(Command::CompareAndSwap {
            key: req_hex_bytes(line, d, m, "key_hex")?,
            expected: match m.get("expected") { None | Some(JsonValue::Null) => None, Some(v) => Some(parse_typed_value(line, d, v)?) },
            replacement: match m.get("replacement") { None | Some(JsonValue::Null) => None, Some(v) => Some(parse_typed_value(line, d, v)?) },
        }),
        "increment" => Ok(Command::Increment { key: req_hex_bytes(line, d, m, "key_hex")?, delta: req_i64(line, d, m, "delta")? }),
        "alloc_id" => Ok(Command::AllocateIdentity),
        "batch" => {
            let mut cmds = Vec::new();
            for item in req_array(line, d, m, "commands")? {
                let JsonValue::Object(sub) = item else { return Err(NdjsonError::new(line, d, "batch item not object")); };
                cmds.push(parse_command_obj(line, d, sub)?);
            }
            Ok(Command::Batch(cmds))
        }
        other => Err(NdjsonError::new(line, d, format!("unknown core op {other:?}"))),
    }
}

pub fn parse_core_request(line: usize, m: &BTreeMap<String, JsonValue>) -> Result<Request, NdjsonError> {
    Ok(Request::new(req_identity(line, "core", m, "client")?, req_u64(line, "core", m, "sequence")?, parse_command_obj(line, "core", m)?))
}

#[derive(Clone, Debug)]
pub struct CoreTraceAdapter {
    pub kernel: Kernel,
    pub events_applied: usize,
    pub rejections_verified: usize,
}

impl CoreTraceAdapter {
    pub fn new(config: KernelConfig) -> Result<Self, ReplayClockError> {
        Ok(Self { kernel: Kernel::new(config)?, events_applied: 0, rejections_verified: 0 })
    }
    pub fn apply_line(&mut self, line: usize, text: &str) -> Result<Option<Request>, NdjsonError> {
        self.apply_obj(line, &parse_json_object_line(line, "core", text)?)
    }
    pub fn apply_obj(&mut self, line: usize, obj: &BTreeMap<String, JsonValue>) -> Result<Option<Request>, NdjsonError> {
        if req_str(line, "core", obj, "domain")? != "core" {
            return Err(NdjsonError::new(line, "core", "expected domain 'core'"));
        }
        let req = parse_core_request(line, obj)?;
        let expect = req_str(line, "core", obj, "expect")?;
        let pre = self.kernel.encode();
        match self.kernel.apply(&req) {
            Ok(resp) => match (&resp.status, expect) {
                (ResponseStatus::Applied(_), "applied") => { self.events_applied += 1; Ok(Some(req)) }
                (ResponseStatus::Rejected(StateError::CompareMismatch { .. }), "rejected:CompareMismatch")
                | (ResponseStatus::Rejected(StateError::ExpectedSignedInteger { .. }), "rejected:ExpectedSignedInteger")
                | (ResponseStatus::Rejected(StateError::ArithmeticOverflow { .. }), "rejected:ArithmeticOverflow") => {
                    self.events_applied += 1;
                    self.rejections_verified += 1;
                    Ok(Some(req))
                }
                _ => Err(NdjsonError::new(line, "core", format!("expect={expect:?} mismatched {:?}", resp.status))),
            },
            Err(err) => {
                if self.kernel.encode() != pre { return Err(NdjsonError::new(line, "core", "kernel mutated on error")); }
                let ok = matches!((&err, expect), (ApplyError::ConflictingRetry { .. }, "error:ConflictingRetry") | (ApplyError::InvalidClient, "error:InvalidClient"));
                if ok { self.rejections_verified += 1; Ok(None) } else { Err(NdjsonError::new(line, "core", format!("expect={expect:?} mismatched {err}"))) }
            }
        }
    }
}
