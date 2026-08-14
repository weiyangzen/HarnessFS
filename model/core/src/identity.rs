use core::fmt;

use crate::codec::{DecodeError, Decoder, Encoder};

/// A byte-ordered, platform-independent 128-bit model identity.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Identity([u8; 16]);

impl Identity {
    pub const NIL: Self = Self([0; 16]);

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub(crate) fn encode_body(&self, encoder: &mut Encoder) {
        encoder.raw(&self.0);
    }

    pub(crate) fn decode_body(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(Self(decoder.array()?))
    }
}

impl fmt::Display for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, byte) in self.0.iter().enumerate() {
            if matches!(index, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Failure to allocate the next identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentityError {
    Exhausted,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("identity counter exhausted")
    }
}

impl std::error::Error for IdentityError {}

/// A deterministic allocator driven only by its 128-bit seed and counter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdentityAllocator {
    seed: [u8; 16],
    next_counter: u64,
}

impl IdentityAllocator {
    pub const fn new(seed: [u8; 16]) -> Self {
        Self {
            seed,
            next_counter: 0,
        }
    }

    pub const fn with_counter(seed: [u8; 16], next_counter: u64) -> Self {
        Self { seed, next_counter }
    }

    pub const fn seed(&self) -> &[u8; 16] {
        &self.seed
    }

    pub const fn next_counter(&self) -> u64 {
        self.next_counter
    }

    pub fn allocate(&mut self) -> Result<Identity, IdentityError> {
        let counter = self.next_counter;
        self.next_counter = counter.checked_add(1).ok_or(IdentityError::Exhausted)?;
        let left = u64::from_be_bytes(self.seed[..8].try_into().expect("fixed seed half"));
        let right = u64::from_be_bytes(self.seed[8..].try_into().expect("fixed seed half"));
        let high = splitmix64(left ^ counter.rotate_left(17) ^ 0xa076_1d64_78bd_642f);
        let low = splitmix64(right ^ counter ^ high.rotate_right(11) ^ 0xe703_7ed1_a0b4_28db);
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&high.to_be_bytes());
        bytes[8..].copy_from_slice(&low.to_be_bytes());
        // NIL is reserved for invalid identities. `high` is a permutation of
        // the counter, so changing the low half for its sole all-zero output
        // cannot collide with another counter for the same seed.
        if bytes == [0; 16] {
            bytes[15] = 1;
        }
        Ok(Identity(bytes))
    }

    pub(crate) fn encode_body(&self, encoder: &mut Encoder) {
        encoder.raw(&self.seed);
        encoder.u64(self.next_counter);
    }

    pub(crate) fn decode_body(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let seed = decoder.array()?;
        let next_counter = decoder.u64()?;
        Ok(Self { seed, next_counter })
    }
}

fn splitmix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

pub(crate) fn decode_non_nil_identity(
    decoder: &mut Decoder<'_>,
    what: &'static str,
) -> Result<Identity, DecodeError> {
    let identity = Identity::decode_body(decoder)?;
    if identity == Identity::NIL {
        return Err(DecodeError::InvalidField { what, value: 0 });
    }
    Ok(identity)
}
