use core::fmt;

pub(crate) const MAX_NESTING: u16 = 64;
pub(crate) const MAX_COLLECTION_ITEMS: u32 = 1_000_000;
pub(crate) const MAX_BLOB_BYTES: u32 = 16 * 1024 * 1024;

/// Configurable resource limits applied before allocating decoded data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodeLimits {
    pub max_nesting: u16,
    pub max_collection_items: u32,
    pub max_blob_bytes: u32,
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_nesting: MAX_NESTING,
            max_collection_items: MAX_COLLECTION_ITEMS,
            max_blob_bytes: MAX_BLOB_BYTES,
        }
    }
}

/// The versioned object whose bytes failed to decode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeTarget {
    Value,
    Command,
    Request,
    Response,
    State,
}

impl fmt::Display for DecodeTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Value => "value",
            Self::Command => "command",
            Self::Request => "request",
            Self::Response => "response",
            Self::State => "state",
        })
    }
}

/// A precise failure returned for malformed or incompatible bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DecodeError {
    UnexpectedEnd {
        offset: usize,
        needed: usize,
        remaining: usize,
    },
    InvalidMagic {
        target: DecodeTarget,
        found: [u8; 4],
    },
    UnsupportedVersion {
        target: DecodeTarget,
        found: u16,
        supported: u16,
    },
    UnknownTag {
        target: DecodeTarget,
        tag: u8,
        offset: usize,
    },
    InvalidBoolean {
        value: u8,
        offset: usize,
    },
    InvalidUtf8 {
        offset: usize,
    },
    LimitExceeded {
        what: &'static str,
        found: u64,
        limit: u64,
    },
    NonCanonicalOrder {
        what: &'static str,
        index: usize,
    },
    DuplicateKey {
        what: &'static str,
        index: usize,
    },
    InvalidField {
        what: &'static str,
        value: u64,
    },
    InvalidState {
        what: &'static str,
        index: usize,
    },
    TrailingBytes {
        offset: usize,
        count: usize,
    },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEnd {
                offset,
                needed,
                remaining,
            } => write!(
                f,
                "truncated input at byte {offset}: need {needed} bytes, have {remaining}"
            ),
            Self::InvalidMagic { target, found } => {
                write!(f, "invalid {target} magic: {found:02x?}")
            }
            Self::UnsupportedVersion {
                target,
                found,
                supported,
            } => write!(
                f,
                "unsupported {target} version {found}; supported version is {supported}"
            ),
            Self::UnknownTag {
                target,
                tag,
                offset,
            } => write!(f, "unknown {target} tag {tag} at byte {offset}"),
            Self::InvalidBoolean { value, offset } => {
                write!(f, "invalid boolean {value} at byte {offset}")
            }
            Self::InvalidUtf8 { offset } => write!(f, "invalid UTF-8 at byte {offset}"),
            Self::LimitExceeded { what, found, limit } => {
                write!(f, "{what} {found} exceeds decode limit {limit}")
            }
            Self::NonCanonicalOrder { what, index } => {
                write!(f, "non-canonical {what} order at item {index}")
            }
            Self::DuplicateKey { what, index } => {
                write!(f, "duplicate {what} key at item {index}")
            }
            Self::InvalidField { what, value } => write!(f, "invalid {what}: {value}"),
            Self::InvalidState { what, index } => {
                write!(f, "invalid {what} at replay item {index}")
            }
            Self::TrailingBytes { offset, count } => {
                write!(f, "{count} trailing bytes starting at byte {offset}")
            }
        }
    }
}

impl std::error::Error for DecodeError {}

pub(crate) struct Encoder {
    bytes: Vec<u8>,
}

impl Encoder {
    pub(crate) fn new(magic: [u8; 4], version: u16) -> Self {
        let mut encoder = Self { bytes: Vec::new() };
        encoder.raw(&magic);
        encoder.u16(version);
        encoder
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        self.bytes
    }

    pub(crate) fn raw(&mut self, value: &[u8]) {
        self.bytes.extend_from_slice(value);
    }

    pub(crate) fn u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    pub(crate) fn u16(&mut self, value: u16) {
        self.raw(&value.to_be_bytes());
    }

    pub(crate) fn u32(&mut self, value: u32) {
        self.raw(&value.to_be_bytes());
    }

    pub(crate) fn u64(&mut self, value: u64) {
        self.raw(&value.to_be_bytes());
    }

    pub(crate) fn i64(&mut self, value: i64) {
        self.raw(&value.to_be_bytes());
    }

    pub(crate) fn len(&mut self, value: usize) {
        self.u32(u32::try_from(value).expect("encoded collections must fit in u32"));
    }

    pub(crate) fn blob(&mut self, value: &[u8]) {
        self.len(value.len());
        self.raw(value);
    }

    pub(crate) fn text(&mut self, value: &str) {
        self.blob(value.as_bytes());
    }
}

pub(crate) struct Decoder<'a> {
    input: &'a [u8],
    offset: usize,
    limits: DecodeLimits,
}

impl<'a> Decoder<'a> {
    pub(crate) fn new(input: &'a [u8], limits: DecodeLimits) -> Self {
        Self {
            input,
            offset: 0,
            limits,
        }
    }

    pub(crate) fn header(
        &mut self,
        magic: [u8; 4],
        version: u16,
        target: DecodeTarget,
    ) -> Result<(), DecodeError> {
        let found = self.array::<4>()?;
        if found != magic {
            return Err(DecodeError::InvalidMagic { target, found });
        }
        let found = self.u16()?;
        if found != version {
            return Err(DecodeError::UnsupportedVersion {
                target,
                found,
                supported: version,
            });
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<(), DecodeError> {
        if self.offset == self.input.len() {
            Ok(())
        } else {
            Err(DecodeError::TrailingBytes {
                offset: self.offset,
                count: self.input.len() - self.offset,
            })
        }
    }

    pub(crate) fn offset(&self) -> usize {
        self.offset
    }

    pub(crate) fn limits(&self) -> DecodeLimits {
        self.limits
    }

    pub(crate) fn take(&mut self, count: usize) -> Result<&'a [u8], DecodeError> {
        let remaining = self.input.len().saturating_sub(self.offset);
        if remaining < count {
            return Err(DecodeError::UnexpectedEnd {
                offset: self.offset,
                needed: count,
                remaining,
            });
        }
        let start = self.offset;
        self.offset += count;
        Ok(&self.input[start..self.offset])
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let mut value = [0; N];
        value.copy_from_slice(self.take(N)?);
        Ok(value)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    pub(crate) fn i64(&mut self) -> Result<i64, DecodeError> {
        Ok(i64::from_be_bytes(self.array()?))
    }

    pub(crate) fn count(&mut self, what: &'static str) -> Result<usize, DecodeError> {
        let value = self.u32()?;
        if value > self.limits.max_collection_items {
            return Err(DecodeError::LimitExceeded {
                what,
                found: u64::from(value),
                limit: u64::from(self.limits.max_collection_items),
            });
        }
        Ok(value as usize)
    }

    pub(crate) fn blob(&mut self, what: &'static str) -> Result<Vec<u8>, DecodeError> {
        let value = self.u32()?;
        if value > self.limits.max_blob_bytes {
            return Err(DecodeError::LimitExceeded {
                what,
                found: u64::from(value),
                limit: u64::from(self.limits.max_blob_bytes),
            });
        }
        Ok(self.take(value as usize)?.to_vec())
    }

    pub(crate) fn text(&mut self, what: &'static str) -> Result<String, DecodeError> {
        let start = self.offset + 4;
        let bytes = self.blob(what)?;
        String::from_utf8(bytes).map_err(|_| DecodeError::InvalidUtf8 { offset: start })
    }
}
