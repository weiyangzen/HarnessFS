use std::collections::BTreeMap;

use crate::codec::{DecodeError, DecodeLimits, DecodeTarget, Decoder, Encoder};
use crate::kernel::FORMAT_VERSION;

const VALUE_MAGIC: [u8; 4] = *b"HFCV";

/// The portable value domain used by core commands and later model layers.
///
/// Maps use byte keys and ordered storage, avoiding locale, Unicode
/// normalization, floating-point, and randomized-hash ambiguities.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Value {
    Null,
    Bool(bool),
    Unsigned(u64),
    Signed(i64),
    Bytes(Vec<u8>),
    Text(String),
    List(Vec<Value>),
    Map(BTreeMap<Vec<u8>, Value>),
}

impl Value {
    /// Encode this value using the current, canonical value format.
    pub fn encode(&self) -> Vec<u8> {
        let mut encoder = Encoder::new(VALUE_MAGIC, FORMAT_VERSION);
        self.encode_body(&mut encoder);
        encoder.finish()
    }

    /// Decode canonical bytes with the default allocation and nesting limits.
    pub fn decode(input: &[u8]) -> Result<Self, DecodeError> {
        Self::decode_with_limits(input, DecodeLimits::default())
    }

    /// Decode canonical bytes with caller-selected resource limits.
    pub fn decode_with_limits(
        input: &[u8],
        limits: DecodeLimits,
    ) -> Result<Self, DecodeError> {
        let mut decoder = Decoder::new(input, limits);
        decoder.header(VALUE_MAGIC, FORMAT_VERSION, DecodeTarget::Value)?;
        let value = Self::decode_body(&mut decoder, 0)?;
        decoder.finish()?;
        Ok(value)
    }

    pub(crate) fn encode_body(&self, encoder: &mut Encoder) {
        match self {
            Self::Null => encoder.u8(0),
            Self::Bool(value) => {
                encoder.u8(1);
                encoder.u8(u8::from(*value));
            }
            Self::Unsigned(value) => {
                encoder.u8(2);
                encoder.u64(*value);
            }
            Self::Signed(value) => {
                encoder.u8(3);
                encoder.i64(*value);
            }
            Self::Bytes(value) => {
                encoder.u8(4);
                encoder.blob(value);
            }
            Self::Text(value) => {
                encoder.u8(5);
                encoder.text(value);
            }
            Self::List(values) => {
                encoder.u8(6);
                encoder.len(values.len());
                for value in values {
                    value.encode_body(encoder);
                }
            }
            Self::Map(values) => {
                encoder.u8(7);
                encoder.len(values.len());
                for (key, value) in values {
                    encoder.blob(key);
                    value.encode_body(encoder);
                }
            }
        }
    }

    pub(crate) fn decode_body(
        decoder: &mut Decoder<'_>,
        depth: u16,
    ) -> Result<Self, DecodeError> {
        if depth > decoder.limits().max_nesting {
            return Err(DecodeError::LimitExceeded {
                what: "value nesting",
                found: u64::from(depth),
                limit: u64::from(decoder.limits().max_nesting),
            });
        }
        let offset = decoder.offset();
        match decoder.u8()? {
            0 => Ok(Self::Null),
            1 => match decoder.u8()? {
                0 => Ok(Self::Bool(false)),
                1 => Ok(Self::Bool(true)),
                value => Err(DecodeError::InvalidBoolean {
                    value,
                    offset: decoder.offset() - 1,
                }),
            },
            2 => Ok(Self::Unsigned(decoder.u64()?)),
            3 => Ok(Self::Signed(decoder.i64()?)),
            4 => Ok(Self::Bytes(decoder.blob("value bytes")?)),
            5 => Ok(Self::Text(decoder.text("value text")?)),
            6 => {
                let count = decoder.count("list items")?;
                let mut values = Vec::with_capacity(count);
                for _ in 0..count {
                    values.push(Self::decode_body(decoder, depth + 1)?);
                }
                Ok(Self::List(values))
            }
            7 => {
                let count = decoder.count("map items")?;
                let mut values = BTreeMap::new();
                let mut previous: Option<Vec<u8>> = None;
                for index in 0..count {
                    let key = decoder.blob("map key")?;
                    if let Some(last) = &previous {
                        if key == *last {
                            return Err(DecodeError::DuplicateKey {
                                what: "value map",
                                index,
                            });
                        }
                        if key < *last {
                            return Err(DecodeError::NonCanonicalOrder {
                                what: "value map",
                                index,
                            });
                        }
                    }
                    let value = Self::decode_body(decoder, depth + 1)?;
                    previous = Some(key.clone());
                    values.insert(key, value);
                }
                Ok(Self::Map(values))
            }
            tag => Err(DecodeError::UnknownTag {
                target: DecodeTarget::Value,
                tag,
                offset,
            }),
        }
    }
}

impl From<bool> for Value {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<u64> for Value {
    fn from(value: u64) -> Self {
        Self::Unsigned(value)
    }
}

impl From<i64> for Value {
    fn from(value: i64) -> Self {
        Self::Signed(value)
    }
}

impl From<Vec<u8>> for Value {
    fn from(value: Vec<u8>) -> Self {
        Self::Bytes(value)
    }
}

impl From<String> for Value {
    fn from(value: String) -> Self {
        Self::Text(value)
    }
}

impl From<&str> for Value {
    fn from(value: &str) -> Self {
        Self::Text(value.to_owned())
    }
}
