use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

impl Json {
    pub fn object(&self) -> Result<&BTreeMap<String, Json>, String> {
        match self {
            Json::Object(value) => Ok(value),
            _ => Err("expected JSON object".into()),
        }
    }

    pub fn array(&self) -> Result<&[Json], String> {
        match self {
            Json::Array(value) => Ok(value),
            _ => Err("expected JSON array".into()),
        }
    }

    pub fn string(&self) -> Result<&str, String> {
        match self {
            Json::String(value) => Ok(value),
            _ => Err("expected JSON string".into()),
        }
    }

    pub fn integer(&self) -> Result<i64, String> {
        match self {
            Json::Number(value) => value
                .parse::<i64>()
                .map_err(|_| "expected JSON integer".into()),
            _ => Err("expected JSON integer".into()),
        }
    }
}

pub fn parse(input: &str) -> Result<Json, String> {
    let mut parser = Parser {
        input: input.as_bytes(),
        cursor: 0,
    };
    let value = parser.value()?;
    parser.space();
    if parser.cursor != parser.input.len() {
        return Err(format!("trailing data at byte {}", parser.cursor));
    }
    Ok(value)
}

struct Parser<'a> {
    input: &'a [u8],
    cursor: usize,
}

impl Parser<'_> {
    fn space(&mut self) {
        while matches!(
            self.input.get(self.cursor),
            Some(b' ' | b'\n' | b'\r' | b'\t')
        ) {
            self.cursor += 1;
        }
    }

    fn value(&mut self) -> Result<Json, String> {
        self.space();
        match self.input.get(self.cursor) {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => self.string().map(Json::String),
            Some(b't') => self.literal(b"true", Json::Bool(true)),
            Some(b'f') => self.literal(b"false", Json::Bool(false)),
            Some(b'n') => self.literal(b"null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(byte) => Err(format!(
                "unexpected byte '{}' at {}",
                *byte as char, self.cursor
            )),
            None => Err("unexpected end of JSON".into()),
        }
    }

    fn literal(&mut self, expected: &[u8], value: Json) -> Result<Json, String> {
        if self.input.get(self.cursor..self.cursor + expected.len()) != Some(expected) {
            return Err(format!("invalid literal at byte {}", self.cursor));
        }
        self.cursor += expected.len();
        Ok(value)
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.cursor;
        if self.input.get(self.cursor) == Some(&b'-') {
            self.cursor += 1;
        }
        if self.input.get(self.cursor) == Some(&b'0') {
            self.cursor += 1;
        } else {
            let digits = self.cursor;
            while matches!(self.input.get(self.cursor), Some(b'0'..=b'9')) {
                self.cursor += 1;
            }
            if digits == self.cursor {
                return Err(format!("invalid number at byte {start}"));
            }
        }
        if self.input.get(self.cursor) == Some(&b'.') {
            self.cursor += 1;
            let digits = self.cursor;
            while matches!(self.input.get(self.cursor), Some(b'0'..=b'9')) {
                self.cursor += 1;
            }
            if digits == self.cursor {
                return Err(format!("invalid fraction at byte {start}"));
            }
        }
        if matches!(self.input.get(self.cursor), Some(b'e' | b'E')) {
            self.cursor += 1;
            if matches!(self.input.get(self.cursor), Some(b'+' | b'-')) {
                self.cursor += 1;
            }
            let digits = self.cursor;
            while matches!(self.input.get(self.cursor), Some(b'0'..=b'9')) {
                self.cursor += 1;
            }
            if digits == self.cursor {
                return Err(format!("invalid exponent at byte {start}"));
            }
        }
        let text = std::str::from_utf8(&self.input[start..self.cursor]).unwrap();
        Ok(Json::Number(text.to_owned()))
    }

    fn string(&mut self) -> Result<String, String> {
        let start = self.cursor;
        self.cursor += 1;
        let mut output = String::new();
        loop {
            let byte = *self
                .input
                .get(self.cursor)
                .ok_or_else(|| format!("unterminated string beginning at byte {start}"))?;
            self.cursor += 1;
            match byte {
                b'"' => return Ok(output),
                b'\\' => {
                    let escaped = *self
                        .input
                        .get(self.cursor)
                        .ok_or_else(|| "unterminated JSON escape".to_string())?;
                    self.cursor += 1;
                    match escaped {
                        b'"' => output.push('"'),
                        b'\\' => output.push('\\'),
                        b'/' => output.push('/'),
                        b'b' => output.push('\u{0008}'),
                        b'f' => output.push('\u{000c}'),
                        b'n' => output.push('\n'),
                        b'r' => output.push('\r'),
                        b't' => output.push('\t'),
                        b'u' => {
                            let value = self.hex4()?;
                            if (0xd800..=0xdbff).contains(&value) {
                                if self.input.get(self.cursor..self.cursor + 2) != Some(b"\\u") {
                                    return Err("high surrogate without low surrogate".into());
                                }
                                self.cursor += 2;
                                let low = self.hex4()?;
                                if !(0xdc00..=0xdfff).contains(&low) {
                                    return Err("invalid low surrogate".into());
                                }
                                let scalar = 0x10000
                                    + (((value - 0xd800) as u32) << 10)
                                    + (low - 0xdc00) as u32;
                                output.push(char::from_u32(scalar).unwrap());
                            } else if (0xdc00..=0xdfff).contains(&value) {
                                return Err("unexpected low surrogate".into());
                            } else {
                                output.push(char::from_u32(value as u32).unwrap());
                            }
                        }
                        _ => return Err(format!("invalid escape at byte {}", self.cursor - 1)),
                    }
                }
                0..=31 => return Err(format!("control byte in string at {}", self.cursor - 1)),
                32..=127 => output.push(byte as char),
                _ => {
                    self.cursor -= 1;
                    let tail = std::str::from_utf8(&self.input[self.cursor..])
                        .map_err(|_| format!("invalid UTF-8 at byte {}", self.cursor))?;
                    let character = tail.chars().next().unwrap();
                    output.push(character);
                    self.cursor += character.len_utf8();
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u16, String> {
        let bytes = self
            .input
            .get(self.cursor..self.cursor + 4)
            .ok_or_else(|| "short unicode escape".to_string())?;
        self.cursor += 4;
        let mut value = 0u16;
        for byte in bytes {
            value = value.checked_mul(16).unwrap();
            value += match byte {
                b'0'..=b'9' => (byte - b'0') as u16,
                b'a'..=b'f' => (byte - b'a' + 10) as u16,
                b'A'..=b'F' => (byte - b'A' + 10) as u16,
                _ => return Err("non-hex digit in unicode escape".into()),
            };
        }
        Ok(value)
    }

    fn array(&mut self) -> Result<Json, String> {
        self.cursor += 1;
        let mut values = Vec::new();
        self.space();
        if self.input.get(self.cursor) == Some(&b']') {
            self.cursor += 1;
            return Ok(Json::Array(values));
        }
        loop {
            values.push(self.value()?);
            self.space();
            match self.input.get(self.cursor) {
                Some(b',') => self.cursor += 1,
                Some(b']') => {
                    self.cursor += 1;
                    return Ok(Json::Array(values));
                }
                _ => return Err(format!("expected ',' or ']' at byte {}", self.cursor)),
            }
        }
    }

    fn object(&mut self) -> Result<Json, String> {
        self.cursor += 1;
        let mut values = BTreeMap::new();
        self.space();
        if self.input.get(self.cursor) == Some(&b'}') {
            self.cursor += 1;
            return Ok(Json::Object(values));
        }
        loop {
            self.space();
            if self.input.get(self.cursor) != Some(&b'"') {
                return Err(format!("expected object key at byte {}", self.cursor));
            }
            let key = self.string()?;
            self.space();
            if self.input.get(self.cursor) != Some(&b':') {
                return Err(format!("expected ':' at byte {}", self.cursor));
            }
            self.cursor += 1;
            let value = self.value()?;
            if values.insert(key.clone(), value).is_some() {
                return Err(format!("duplicate JSON key '{key}'"));
            }
            self.space();
            match self.input.get(self.cursor) {
                Some(b',') => self.cursor += 1,
                Some(b'}') => {
                    self.cursor += 1;
                    return Ok(Json::Object(values));
                }
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.cursor)),
            }
        }
    }
}

pub fn quote(input: &str) -> String {
    let mut output = String::with_capacity(input.len() + 2);
    output.push('"');
    for character in input.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\u{0008}' => output.push_str("\\b"),
            '\u{000c}' => output.push_str("\\f"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            character if character <= '\u{001f}' => {
                use std::fmt::Write;
                write!(&mut output, "\\u{:04x}", character as u32).unwrap();
            }
            _ => output.push(character),
        }
    }
    output.push('"');
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_keys_and_trailing_input() {
        assert!(parse(r#"{"a": 1, "a": 2}"#)
            .unwrap_err()
            .contains("duplicate"));
        assert!(parse("[] false").is_err());
    }

    #[test]
    fn parses_unicode_and_escapes() {
        let value = parse(r#"["a\n\u4e2d\ud83d\ude00",-12,true,null]"#).unwrap();
        assert_eq!(value.array().unwrap()[0].string().unwrap(), "a\n中😀");
        assert_eq!(quote("a\n中"), "\"a\\n中\"");
    }
}
