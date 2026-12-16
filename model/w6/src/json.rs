//! Minimal fail-closed JSON parser and deterministic JSON/NDJSON emitter.

use std::collections::BTreeMap;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    pub fn as_obj(&self) -> Result<&BTreeMap<String, JsonVal>, String> {
        match self { Self::Obj(m) => Ok(m), _ => Err("expected JSON object".into()) }
    }
    pub fn as_arr(&self) -> Result<&[JsonVal], String> {
        match self { Self::Arr(v) => Ok(v), _ => Err("expected JSON array".into()) }
    }
    pub fn as_str(&self) -> Result<&str, String> {
        match self { Self::Str(s) => Ok(s.as_str()), _ => Err("expected JSON string".into()) }
    }
    pub fn as_u64(&self) -> Result<u64, String> {
        match self {
            Self::Uint(u) => Ok(*u),
            Self::Int(i) if *i >= 0 => Ok(*i as u64),
            _ => Err("expected unsigned integer".into()),
        }
    }
    pub fn as_bool(&self) -> Result<bool, String> {
        match self { Self::Bool(b) => Ok(*b), _ => Err("expected boolean".into()) }
    }
}

pub fn get_str<'a>(obj: &'a BTreeMap<String, JsonVal>, k: &str) -> Result<&'a str, String> {
    obj.get(k).ok_or_else(|| format!("missing `{k}`"))?.as_str().map_err(|e| format!("`{k}`: {e}"))
}
pub fn get_u64(obj: &BTreeMap<String, JsonVal>, k: &str) -> Result<u64, String> {
    obj.get(k).ok_or_else(|| format!("missing `{k}`"))?.as_u64().map_err(|e| format!("`{k}`: {e}"))
}
pub fn get_bool(obj: &BTreeMap<String, JsonVal>, k: &str) -> Result<bool, String> {
    obj.get(k).ok_or_else(|| format!("missing `{k}`"))?.as_bool().map_err(|e| format!("`{k}`: {e}"))
}

pub fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""), '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"), '\r' => out.push_str("\\r"), '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn encode_compact(val: &JsonVal) -> String {
    let mut out = String::new();
    write_val(val, &mut out, None, 0);
    out
}

pub fn encode_pretty(val: &JsonVal) -> String {
    let mut out = String::new();
    write_val(val, &mut out, Some(2), 0);
    out.push('\n');
    out
}

fn pad(out: &mut String, n: usize) {
    for _ in 0..n { out.push(' '); }
}

fn write_val(val: &JsonVal, out: &mut String, ind: Option<usize>, d: usize) {
    match val {
        JsonVal::Null => out.push_str("null"),
        JsonVal::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonVal::Int(i) => out.push_str(&i.to_string()),
        JsonVal::Uint(u) => out.push_str(&u.to_string()),
        JsonVal::Str(s) => out.push_str(&escape_json_str(s)),
        JsonVal::Arr(items) => {
            out.push('[');
            let scalar_inline = items.iter().all(|v| matches!(v, JsonVal::Uint(_) | JsonVal::Int(_) | JsonVal::Bool(_)));
            for (i, item) in items.iter().enumerate() {
                if i > 0 { out.push_str(if ind.is_some() && scalar_inline { ", " } else { "," }); }
                if !scalar_inline { if let Some(st) = ind { out.push('\n'); pad(out, (d + 1) * st); } }
                write_val(item, out, if scalar_inline { None } else { ind }, d + 1);
            }
            if !items.is_empty() && !scalar_inline { if let Some(st) = ind { out.push('\n'); pad(out, d * st); } }
            out.push(']');
        }
        JsonVal::Obj(map) => {
            out.push('{');
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 { out.push(','); }
                if let Some(st) = ind { out.push('\n'); pad(out, (d + 1) * st); }
                out.push_str(&escape_json_str(k));
                out.push_str(if ind.is_some() { ": " } else { ":" });
                write_val(v, out, ind, d + 1);
            }
            if !map.is_empty() { if let Some(st) = ind { out.push('\n'); pad(out, d * st); } }
            out.push('}');
        }
    }
}

struct Parser<'a> { b: &'a [u8], p: usize }

pub fn parse_json(input: &str) -> Result<JsonVal, String> {
    let mut pr = Parser { b: input.as_bytes(), p: 0 };
    let v = pr.val(0)?;
    pr.ws();
    if pr.p != pr.b.len() { return Err(format!("trailing JSON bytes at {}", pr.p)); }
    Ok(v)
}

impl<'a> Parser<'a> {
    fn ws(&mut self) { while self.p < self.b.len() && matches!(self.b[self.p], b' ' | b'\t' | b'\r' | b'\n') { self.p += 1; } }
    fn peek(&mut self) -> Option<u8> { self.ws(); self.b.get(self.p).copied() }
    fn val(&mut self, d: usize) -> Result<JsonVal, String> {
        if d > 48 { return Err("JSON depth exceeded".into()); }
        match self.peek().ok_or("unexpected EOF")? {
            b'{' => self.obj(d + 1),
            b'[' => self.arr(d + 1),
            b'"' => self.str().map(JsonVal::Str),
            b't' if self.b[self.p..].starts_with(b"true") => { self.p += 4; Ok(JsonVal::Bool(true)) }
            b'f' if self.b[self.p..].starts_with(b"false") => { self.p += 5; Ok(JsonVal::Bool(false)) }
            b'n' if self.b[self.p..].starts_with(b"null") => { self.p += 4; Ok(JsonVal::Null) }
            b'-' | b'0'..=b'9' => self.num(),
            c => Err(format!("unexpected JSON byte 0x{c:02x}")),
        }
    }
    fn num(&mut self) -> Result<JsonVal, String> {
        let st = self.p;
        let neg = if self.b[self.p] == b'-' { self.p += 1; true } else { false };
        if self.p >= self.b.len() || !self.b[self.p].is_ascii_digit() { return Err("expected digit".into()); }
        if self.b[self.p] == b'0' {
            self.p += 1;
            if matches!(self.b.get(self.p), Some(b'0'..=b'9')) { return Err("leading zero forbidden".into()); }
        } else {
            while self.p < self.b.len() && self.b[self.p].is_ascii_digit() { self.p += 1; }
        }
        if matches!(self.b.get(self.p), Some(b'.' | b'e' | b'E')) { return Err("floats forbidden".into()); }
        let s = std::str::from_utf8(&self.b[st..self.p]).map_err(|_| "utf8")?;
        if neg { s.parse::<i64>().map(JsonVal::Int).map_err(|_| "i64 parse".into()) }
        else { s.parse::<u64>().map(JsonVal::Uint).map_err(|_| "u64 parse".into()) }
    }
    fn str(&mut self) -> Result<String, String> {
        if self.b.get(self.p) != Some(&b'"') { return Err("expected quote".into()); }
        self.p += 1;
        let (mut out, mut seg) = (String::new(), self.p);
        while self.p < self.b.len() {
            let c = self.b[self.p];
            if c == b'"' {
                out.push_str(std::str::from_utf8(&self.b[seg..self.p]).map_err(|_| "utf8")?);
                self.p += 1;
                return Ok(out);
            }
            if c < 0x20 { return Err("unescaped control char".into()); }
            if c == b'\\' {
                out.push_str(std::str::from_utf8(&self.b[seg..self.p]).map_err(|_| "utf8")?);
                self.p += 1;
                let esc = *self.b.get(self.p).ok_or("short escape")?;
                self.p += 1;
                match esc {
                    b'"' => out.push('"'), b'\\' => out.push('\\'), b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'), b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'), b'r' => out.push('\r'), b't' => out.push('\t'),
                    b'u' => {
                        if self.p + 4 > self.b.len() { return Err("short \\u".into()); }
                        let hex = std::str::from_utf8(&self.b[self.p..self.p + 4]).map_err(|_| "utf8")?;
                        let code = u16::from_str_radix(hex, 16).map_err(|_| "bad hex")?;
                        self.p += 4;
                        out.push(char::from_u32(code as u32).ok_or("bad unicode")?);
                    }
                    _ => return Err("unknown escape".into()),
                }
                seg = self.p;
            } else { self.p += 1; }
        }
        Err("unterminated string".into())
    }
    fn arr(&mut self, d: usize) -> Result<JsonVal, String> {
        self.p += 1;
        let mut items = Vec::new();
        if self.peek() == Some(b']') { self.p += 1; return Ok(JsonVal::Arr(items)); }
        loop {
            items.push(self.val(d)?);
            match self.peek() {
                Some(b',') => self.p += 1,
                Some(b']') => { self.p += 1; return Ok(JsonVal::Arr(items)); }
                _ => return Err("expected `,` or `]`".into()),
            }
        }
    }
    fn obj(&mut self, d: usize) -> Result<JsonVal, String> {
        self.p += 1;
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') { self.p += 1; return Ok(JsonVal::Obj(map)); }
        loop {
            self.ws();
            let k = self.str()?;
            if self.peek() != Some(b':') { return Err("expected `:`".into()); }
            self.p += 1;
            let v = self.val(d)?;
            if map.insert(k.clone(), v).is_some() { return Err(format!("duplicate key `{k}`")); }
            match self.peek() {
                Some(b',') => self.p += 1,
                Some(b'}') => { self.p += 1; return Ok(JsonVal::Obj(map)); }
                _ => return Err("expected `,` or `}`".into()),
            }
        }
    }
}
