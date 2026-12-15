//! Deterministic building blocks for HarnessFS independent models.
//!
//! The crate deliberately has no serialization, random-number, or clock
//! dependencies. Model runs are completely described by [`KernelConfig`] and
//! a sequence of [`Request`] values. Every persistent type has one strict,
//! versioned binary representation; decoders reject non-canonical input.

#![forbid(unsafe_code)]

mod codec;
mod identity;
mod kernel;
pub mod ndjson;
mod value;

pub use codec::{DecodeError, DecodeLimits, DecodeTarget};
pub use identity::{Identity, IdentityAllocator, IdentityError};
pub use kernel::{
    ApplyError, Command, CoreState, Kernel, KernelConfig, ReplayClock, ReplayClockError,
    ReplayKernel, Request, Response, ResponseStatus, StateError, StateSnapshot, FORMAT_VERSION,
};
pub use value::Value;
