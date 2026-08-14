use core::fmt;
use std::collections::BTreeMap;

use crate::codec::{DecodeError, DecodeLimits, DecodeTarget, Decoder, Encoder};
use crate::identity::{decode_non_nil_identity, Identity, IdentityAllocator, IdentityError};
use crate::Value;

/// Current binary format version for all replay-kernel objects.
pub const FORMAT_VERSION: u16 = 1;

const COMMAND_MAGIC: [u8; 4] = *b"HFCC";
const REQUEST_MAGIC: [u8; 4] = *b"HFCR";
const RESPONSE_MAGIC: [u8; 4] = *b"HFCP";
const STATE_MAGIC: [u8; 4] = *b"HFCS";

/// Deterministic logical time. It never consults an operating-system clock.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplayClock {
    start: u64,
    step: u64,
    next_tick: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplayClockError {
    ZeroStep,
    Exhausted,
}

impl fmt::Display for ReplayClockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ZeroStep => "replay clock step must be nonzero",
            Self::Exhausted => "replay clock exhausted",
        })
    }
}

impl std::error::Error for ReplayClockError {}

impl ReplayClock {
    pub fn new(start: u64, step: u64) -> Result<Self, ReplayClockError> {
        Self::with_tick(start, step, 0)
    }

    pub fn with_tick(
        start: u64,
        step: u64,
        next_tick: u64,
    ) -> Result<Self, ReplayClockError> {
        if step == 0 {
            return Err(ReplayClockError::ZeroStep);
        }
        start
            .checked_add(
                step.checked_mul(next_tick)
                    .ok_or(ReplayClockError::Exhausted)?,
            )
            .ok_or(ReplayClockError::Exhausted)?;
        Ok(Self {
            start,
            step,
            next_tick,
        })
    }

    pub const fn start(&self) -> u64 {
        self.start
    }

    pub const fn step(&self) -> u64 {
        self.step
    }

    pub const fn next_tick(&self) -> u64 {
        self.next_tick
    }

    pub fn peek(&self) -> Result<u64, ReplayClockError> {
        self.start
            .checked_add(
                self.step
                    .checked_mul(self.next_tick)
                    .ok_or(ReplayClockError::Exhausted)?,
            )
            .ok_or(ReplayClockError::Exhausted)
    }

    /// Issue the next timestamp and atomically advance one tick.
    pub fn issue(&mut self) -> Result<u64, ReplayClockError> {
        let timestamp = self.peek()?;
        let next_tick = self
            .next_tick
            .checked_add(1)
            .ok_or(ReplayClockError::Exhausted)?;
        // Ensure the next state is itself representable before committing it.
        self.start
            .checked_add(
                self.step
                    .checked_mul(next_tick)
                    .ok_or(ReplayClockError::Exhausted)?,
            )
            .ok_or(ReplayClockError::Exhausted)?;
        self.next_tick = next_tick;
        Ok(timestamp)
    }

    pub fn advance(&mut self, ticks: u64) -> Result<(), ReplayClockError> {
        let next_tick = self
            .next_tick
            .checked_add(ticks)
            .ok_or(ReplayClockError::Exhausted)?;
        self.start
            .checked_add(
                self.step
                    .checked_mul(next_tick)
                    .ok_or(ReplayClockError::Exhausted)?,
            )
            .ok_or(ReplayClockError::Exhausted)?;
        self.next_tick = next_tick;
        Ok(())
    }

    fn encode_body(&self, encoder: &mut Encoder) {
        encoder.u64(self.start);
        encoder.u64(self.step);
        encoder.u64(self.next_tick);
    }

    fn decode_body(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let start = decoder.u64()?;
        let step = decoder.u64()?;
        let next_tick = decoder.u64()?;
        Self::with_tick(start, step, next_tick).map_err(|error| DecodeError::InvalidField {
            what: match error {
                ReplayClockError::ZeroStep => "replay clock step",
                ReplayClockError::Exhausted => "replay clock range",
            },
            value: step,
        })
    }
}

/// Complete deterministic inputs for a fresh replay kernel.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KernelConfig {
    pub identity_seed: [u8; 16],
    pub clock_start: u64,
    pub clock_step: u64,
}

impl KernelConfig {
    pub const fn new(identity_seed: [u8; 16], clock_start: u64, clock_step: u64) -> Self {
        Self {
            identity_seed,
            clock_start,
            clock_step,
        }
    }
}

/// Small, composable operations provided by the replay kernel.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Command {
    Get {
        key: Vec<u8>,
    },
    Put {
        key: Vec<u8>,
        value: Value,
    },
    Delete {
        key: Vec<u8>,
    },
    CompareAndSwap {
        key: Vec<u8>,
        expected: Option<Value>,
        replacement: Option<Value>,
    },
    Increment {
        key: Vec<u8>,
        delta: i64,
    },
    AllocateIdentity,
    Batch(Vec<Command>),
}

impl Command {
    pub fn encode(&self) -> Vec<u8> {
        let mut encoder = Encoder::new(COMMAND_MAGIC, FORMAT_VERSION);
        self.encode_body(&mut encoder);
        encoder.finish()
    }

    pub fn decode(input: &[u8]) -> Result<Self, DecodeError> {
        Self::decode_with_limits(input, DecodeLimits::default())
    }

    pub fn decode_with_limits(
        input: &[u8],
        limits: DecodeLimits,
    ) -> Result<Self, DecodeError> {
        let mut decoder = Decoder::new(input, limits);
        decoder.header(COMMAND_MAGIC, FORMAT_VERSION, DecodeTarget::Command)?;
        let command = Self::decode_body(&mut decoder, 0)?;
        decoder.finish()?;
        Ok(command)
    }

    fn encode_body(&self, encoder: &mut Encoder) {
        match self {
            Self::Get { key } => {
                encoder.u8(0);
                encoder.blob(key);
            }
            Self::Put { key, value } => {
                encoder.u8(1);
                encoder.blob(key);
                value.encode_body(encoder);
            }
            Self::Delete { key } => {
                encoder.u8(2);
                encoder.blob(key);
            }
            Self::CompareAndSwap {
                key,
                expected,
                replacement,
            } => {
                encoder.u8(3);
                encoder.blob(key);
                encode_option(expected, encoder);
                encode_option(replacement, encoder);
            }
            Self::Increment { key, delta } => {
                encoder.u8(4);
                encoder.blob(key);
                encoder.i64(*delta);
            }
            Self::AllocateIdentity => encoder.u8(5),
            Self::Batch(commands) => {
                encoder.u8(6);
                encoder.len(commands.len());
                for command in commands {
                    command.encode_body(encoder);
                }
            }
        }
    }

    fn decode_body(decoder: &mut Decoder<'_>, depth: u16) -> Result<Self, DecodeError> {
        if depth > decoder.limits().max_nesting {
            return Err(DecodeError::LimitExceeded {
                what: "command nesting",
                found: u64::from(depth),
                limit: u64::from(decoder.limits().max_nesting),
            });
        }
        let offset = decoder.offset();
        match decoder.u8()? {
            0 => Ok(Self::Get {
                key: decoder.blob("command key")?,
            }),
            1 => Ok(Self::Put {
                key: decoder.blob("command key")?,
                value: Value::decode_body(decoder, depth + 1)?,
            }),
            2 => Ok(Self::Delete {
                key: decoder.blob("command key")?,
            }),
            3 => Ok(Self::CompareAndSwap {
                key: decoder.blob("command key")?,
                expected: decode_option(decoder, depth + 1)?,
                replacement: decode_option(decoder, depth + 1)?,
            }),
            4 => Ok(Self::Increment {
                key: decoder.blob("command key")?,
                delta: decoder.i64()?,
            }),
            5 => Ok(Self::AllocateIdentity),
            6 => {
                let count = decoder.count("batch commands")?;
                let mut commands = Vec::with_capacity(count);
                for _ in 0..count {
                    commands.push(Self::decode_body(decoder, depth + 1)?);
                }
                Ok(Self::Batch(commands))
            }
            tag => Err(DecodeError::UnknownTag {
                target: DecodeTarget::Command,
                tag,
                offset,
            }),
        }
    }
}

fn encode_option(value: &Option<Value>, encoder: &mut Encoder) {
    match value {
        None => encoder.u8(0),
        Some(value) => {
            encoder.u8(1);
            value.encode_body(encoder);
        }
    }
}

fn decode_option(decoder: &mut Decoder<'_>, depth: u16) -> Result<Option<Value>, DecodeError> {
    match decoder.u8()? {
        0 => Ok(None),
        1 => Ok(Some(Value::decode_body(decoder, depth)?)),
        value => Err(DecodeError::InvalidBoolean {
            value,
            offset: decoder.offset() - 1,
        }),
    }
}

/// A client request identity plus one core command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    pub client: Identity,
    pub sequence: u64,
    pub command: Command,
}

impl Request {
    pub const fn new(client: Identity, sequence: u64, command: Command) -> Self {
        Self {
            client,
            sequence,
            command,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut encoder = Encoder::new(REQUEST_MAGIC, FORMAT_VERSION);
        self.client.encode_body(&mut encoder);
        encoder.u64(self.sequence);
        self.command.encode_body(&mut encoder);
        encoder.finish()
    }

    pub fn decode(input: &[u8]) -> Result<Self, DecodeError> {
        Self::decode_with_limits(input, DecodeLimits::default())
    }

    pub fn decode_with_limits(
        input: &[u8],
        limits: DecodeLimits,
    ) -> Result<Self, DecodeError> {
        let mut decoder = Decoder::new(input, limits);
        decoder.header(REQUEST_MAGIC, FORMAT_VERSION, DecodeTarget::Request)?;
        let client = decode_non_nil_identity(&mut decoder, "request client")?;
        let sequence = decoder.u64()?;
        let command = Command::decode_body(&mut decoder, 0)?;
        decoder.finish()?;
        Ok(Self {
            client,
            sequence,
            command,
        })
    }
}

/// A deterministic command-level rejection. Rejections are replayable results,
/// so retrying the same request yields the same response identity and bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StateError {
    CompareMismatch { current: Option<Value> },
    ExpectedSignedInteger { current: Option<Value> },
    ArithmeticOverflow { current: i64, delta: i64 },
    IdentityExhausted,
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CompareMismatch { .. } => f.write_str("compare-and-swap value did not match"),
            Self::ExpectedSignedInteger { .. } => {
                f.write_str("increment target is not a signed integer")
            }
            Self::ArithmeticOverflow { current, delta } => {
                write!(f, "signed increment overflow: {current} + {delta}")
            }
            Self::IdentityExhausted => f.write_str("identity counter exhausted"),
        }
    }
}

impl std::error::Error for StateError {}

impl StateError {
    fn encode_body(&self, encoder: &mut Encoder) {
        match self {
            Self::CompareMismatch { current } => {
                encoder.u8(0);
                encode_option(current, encoder);
            }
            Self::ExpectedSignedInteger { current } => {
                encoder.u8(1);
                encode_option(current, encoder);
            }
            Self::ArithmeticOverflow { current, delta } => {
                encoder.u8(2);
                encoder.i64(*current);
                encoder.i64(*delta);
            }
            Self::IdentityExhausted => encoder.u8(3),
        }
    }

    fn decode_body(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let offset = decoder.offset();
        match decoder.u8()? {
            0 => Ok(Self::CompareMismatch {
                current: decode_option(decoder, 0)?,
            }),
            1 => Ok(Self::ExpectedSignedInteger {
                current: decode_option(decoder, 0)?,
            }),
            2 => Ok(Self::ArithmeticOverflow {
                current: decoder.i64()?,
                delta: decoder.i64()?,
            }),
            3 => Ok(Self::IdentityExhausted),
            tag => Err(DecodeError::UnknownTag {
                target: DecodeTarget::Response,
                tag,
                offset,
            }),
        }
    }
}

/// Outcome carried by a response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResponseStatus {
    Applied(Value),
    Rejected(StateError),
}

/// Stable output of a first application or any identical retry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Response {
    pub identity: Identity,
    pub timestamp: u64,
    pub status: ResponseStatus,
}

impl Response {
    pub fn encode(&self) -> Vec<u8> {
        let mut encoder = Encoder::new(RESPONSE_MAGIC, FORMAT_VERSION);
        self.encode_body(&mut encoder);
        encoder.finish()
    }

    pub fn decode(input: &[u8]) -> Result<Self, DecodeError> {
        Self::decode_with_limits(input, DecodeLimits::default())
    }

    pub fn decode_with_limits(
        input: &[u8],
        limits: DecodeLimits,
    ) -> Result<Self, DecodeError> {
        let mut decoder = Decoder::new(input, limits);
        decoder.header(RESPONSE_MAGIC, FORMAT_VERSION, DecodeTarget::Response)?;
        let response = Self::decode_body(&mut decoder)?;
        decoder.finish()?;
        Ok(response)
    }

    fn encode_body(&self, encoder: &mut Encoder) {
        self.identity.encode_body(encoder);
        encoder.u64(self.timestamp);
        match &self.status {
            ResponseStatus::Applied(value) => {
                encoder.u8(0);
                value.encode_body(encoder);
            }
            ResponseStatus::Rejected(error) => {
                encoder.u8(1);
                error.encode_body(encoder);
            }
        }
    }

    fn decode_body(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let identity = decode_non_nil_identity(decoder, "response identity")?;
        let timestamp = decoder.u64()?;
        let offset = decoder.offset();
        let status = match decoder.u8()? {
            0 => ResponseStatus::Applied(Value::decode_body(decoder, 0)?),
            1 => ResponseStatus::Rejected(StateError::decode_body(decoder)?),
            tag => {
                return Err(DecodeError::UnknownTag {
                    target: DecodeTarget::Response,
                    tag,
                    offset,
                })
            }
        };
        Ok(Self {
            identity,
            timestamp,
            status,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CachedResponse {
    command: Vec<u8>,
    response: Response,
}

/// Failures that prevent a request from producing a cacheable response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApplyError {
    InvalidClient,
    ConflictingRetry {
        client: Identity,
        sequence: u64,
    },
    Clock(ReplayClockError),
    Identity(IdentityError),
}

impl fmt::Display for ApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidClient => f.write_str("request client identity must not be nil"),
            Self::ConflictingRetry { client, sequence } => write!(
                f,
                "request {client}/{sequence} was retried with a different command"
            ),
            Self::Clock(error) => write!(f, "replay clock failed: {error}"),
            Self::Identity(error) => write!(f, "identity allocation failed: {error}"),
        }
    }
}

impl std::error::Error for ApplyError {}

impl From<ReplayClockError> for ApplyError {
    fn from(value: ReplayClockError) -> Self {
        Self::Clock(value)
    }
}

impl From<IdentityError> for ApplyError {
    fn from(value: IdentityError) -> Self {
        Self::Identity(value)
    }
}

/// A convenient owned view for assertions and history recording.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StateSnapshot {
    pub values: BTreeMap<Vec<u8>, Value>,
    pub next_timestamp: u64,
    pub next_identity_counter: u64,
    pub response_count: usize,
}

/// Byte-stable state container and deterministic request replay engine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Kernel {
    clock: ReplayClock,
    identities: IdentityAllocator,
    values: BTreeMap<Vec<u8>, Value>,
    responses: BTreeMap<(Identity, u64), CachedResponse>,
}

/// Descriptive aliases used by model layers that treat the engine as state or
/// as a replay service, respectively.
pub type CoreState = Kernel;
pub type ReplayKernel = Kernel;

impl Kernel {
    pub fn new(config: KernelConfig) -> Result<Self, ReplayClockError> {
        Ok(Self {
            clock: ReplayClock::new(config.clock_start, config.clock_step)?,
            identities: IdentityAllocator::new(config.identity_seed),
            values: BTreeMap::new(),
            responses: BTreeMap::new(),
        })
    }

    pub fn clock(&self) -> &ReplayClock {
        &self.clock
    }

    pub fn identities(&self) -> &IdentityAllocator {
        &self.identities
    }

    pub fn values(&self) -> &BTreeMap<Vec<u8>, Value> {
        &self.values
    }

    pub fn response_count(&self) -> usize {
        self.responses.len()
    }

    pub fn snapshot(&self) -> Result<StateSnapshot, ReplayClockError> {
        Ok(StateSnapshot {
            values: self.values.clone(),
            next_timestamp: self.clock.peek()?,
            next_identity_counter: self.identities.next_counter(),
            response_count: self.responses.len(),
        })
    }

    /// Apply a request atomically. Identical retries return the cached response
    /// without consuming time or identity state. Conflicting retries fail.
    pub fn apply(&mut self, request: &Request) -> Result<Response, ApplyError> {
        if request.client == Identity::NIL {
            return Err(ApplyError::InvalidClient);
        }
        let request_key = (request.client, request.sequence);
        let command_bytes = request.command.encode();
        if let Some(cached) = self.responses.get(&request_key) {
            if cached.command == command_bytes {
                return Ok(cached.response.clone());
            }
            return Err(ApplyError::ConflictingRetry {
                client: request.client,
                sequence: request.sequence,
            });
        }

        // Staging the complete kernel makes clock, IDs, values, and dedup state
        // one transaction even when an allocation or clock range is exhausted.
        let mut staged = self.clone();
        let timestamp = staged.clock.issue()?;
        let response_identity = staged.identities.allocate()?;
        let status = match execute(
            &request.command,
            &mut staged.values,
            &mut staged.identities,
        ) {
            Ok(value) => ResponseStatus::Applied(value),
            Err(error) => ResponseStatus::Rejected(error),
        };
        let response = Response {
            identity: response_identity,
            timestamp,
            status,
        };
        staged.responses.insert(
            request_key,
            CachedResponse {
                command: command_bytes,
                response: response.clone(),
            },
        );
        *self = staged;
        Ok(response)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut encoder = Encoder::new(STATE_MAGIC, FORMAT_VERSION);
        self.clock.encode_body(&mut encoder);
        self.identities.encode_body(&mut encoder);
        encoder.len(self.values.len());
        for (key, value) in &self.values {
            encoder.blob(key);
            value.encode_body(&mut encoder);
        }
        encoder.len(self.responses.len());
        for ((client, sequence), cached) in &self.responses {
            client.encode_body(&mut encoder);
            encoder.u64(*sequence);
            encoder.blob(&cached.command);
            cached.response.encode_body(&mut encoder);
        }
        encoder.finish()
    }

    pub fn decode(input: &[u8]) -> Result<Self, DecodeError> {
        Self::decode_with_limits(input, DecodeLimits::default())
    }

    pub fn decode_with_limits(
        input: &[u8],
        limits: DecodeLimits,
    ) -> Result<Self, DecodeError> {
        let mut decoder = Decoder::new(input, limits);
        decoder.header(STATE_MAGIC, FORMAT_VERSION, DecodeTarget::State)?;
        let clock = ReplayClock::decode_body(&mut decoder)?;
        let identities = IdentityAllocator::decode_body(&mut decoder)?;

        let value_count = decoder.count("state values")?;
        let mut values = BTreeMap::new();
        let mut previous_key: Option<Vec<u8>> = None;
        for index in 0..value_count {
            let key = decoder.blob("state key")?;
            ensure_byte_key_order(&previous_key, &key, "state", index)?;
            let value = Value::decode_body(&mut decoder, 0)?;
            previous_key = Some(key.clone());
            values.insert(key, value);
        }

        let response_count = decoder.count("cached responses")?;
        let mut responses = BTreeMap::new();
        let mut previous_response_key: Option<(Identity, u64)> = None;
        for index in 0..response_count {
            let client = decode_non_nil_identity(&mut decoder, "cached response client")?;
            let sequence = decoder.u64()?;
            let key = (client, sequence);
            ensure_response_key_order(&previous_response_key, &key, index)?;
            let command = decoder.blob("cached command")?;
            // Validate the embedded bytes, including their independent version.
            Command::decode_with_limits(&command, limits)?;
            let response = Response::decode_body(&mut decoder)?;
            previous_response_key = Some(key);
            responses.insert(key, CachedResponse { command, response });
        }
        decoder.finish()?;
        let state = Self {
            clock,
            identities,
            values,
            responses,
        };
        state.validate_reachable(limits)?;
        Ok(state)
    }

    fn validate_reachable(&self, limits: DecodeLimits) -> Result<(), DecodeError> {
        let mut entries: Vec<_> = self.responses.iter().collect();
        entries.sort_by(|left, right| {
            left.1
                .response
                .timestamp
                .cmp(&right.1.response.timestamp)
                .then_with(|| left.0.cmp(right.0))
        });

        let mut clock = ReplayClock::new(self.clock.start, self.clock.step).map_err(|_| {
            DecodeError::InvalidState {
                what: "state clock",
                index: 0,
            }
        })?;
        let mut identities = IdentityAllocator::new(*self.identities.seed());
        let mut values = BTreeMap::new();
        for (index, ((_, _), cached)) in entries.into_iter().enumerate() {
            let timestamp = clock.issue().map_err(|_| DecodeError::InvalidState {
                what: "cached response timestamp",
                index,
            })?;
            let identity = identities
                .allocate()
                .map_err(|_| DecodeError::InvalidState {
                    what: "cached response identity",
                    index,
                })?;
            let command = Command::decode_with_limits(&cached.command, limits)?;
            let status = match execute(&command, &mut values, &mut identities) {
                Ok(value) => ResponseStatus::Applied(value),
                Err(error) => ResponseStatus::Rejected(error),
            };
            let expected = Response {
                identity,
                timestamp,
                status,
            };
            if expected != cached.response {
                return Err(DecodeError::InvalidState {
                    what: "cached response",
                    index,
                });
            }
        }
        if clock != self.clock {
            return Err(DecodeError::InvalidState {
                what: "state clock",
                index: self.responses.len(),
            });
        }
        if identities != self.identities {
            return Err(DecodeError::InvalidState {
                what: "state identity allocator",
                index: self.responses.len(),
            });
        }
        if values != self.values {
            return Err(DecodeError::InvalidState {
                what: "state values",
                index: self.responses.len(),
            });
        }
        Ok(())
    }
}

fn ensure_byte_key_order(
    previous: &Option<Vec<u8>>,
    key: &[u8],
    what: &'static str,
    index: usize,
) -> Result<(), DecodeError> {
    if let Some(previous) = previous {
        if key == previous {
            return Err(DecodeError::DuplicateKey { what, index });
        }
        if key < previous {
            return Err(DecodeError::NonCanonicalOrder { what, index });
        }
    }
    Ok(())
}

fn ensure_response_key_order(
    previous: &Option<(Identity, u64)>,
    key: &(Identity, u64),
    index: usize,
) -> Result<(), DecodeError> {
    if let Some(previous) = previous {
        if key == previous {
            return Err(DecodeError::DuplicateKey {
                what: "response cache",
                index,
            });
        }
        if key < previous {
            return Err(DecodeError::NonCanonicalOrder {
                what: "response cache",
                index,
            });
        }
    }
    Ok(())
}

fn execute(
    command: &Command,
    values: &mut BTreeMap<Vec<u8>, Value>,
    identities: &mut IdentityAllocator,
) -> Result<Value, StateError> {
    match command {
        Command::Get { key } => Ok(option_as_value(values.get(key).cloned())),
        Command::Put { key, value } => Ok(option_as_value(values.insert(key.clone(), value.clone()))),
        Command::Delete { key } => Ok(option_as_value(values.remove(key))),
        Command::CompareAndSwap {
            key,
            expected,
            replacement,
        } => {
            let current = values.get(key).cloned();
            if &current != expected {
                return Err(StateError::CompareMismatch { current });
            }
            match replacement {
                Some(value) => {
                    values.insert(key.clone(), value.clone());
                }
                None => {
                    values.remove(key);
                }
            }
            Ok(option_as_value(current))
        }
        Command::Increment { key, delta } => {
            let current = values.get(key).cloned();
            let base = match current {
                None => 0,
                Some(Value::Signed(value)) => value,
                current => return Err(StateError::ExpectedSignedInteger { current }),
            };
            let result = base
                .checked_add(*delta)
                .ok_or(StateError::ArithmeticOverflow {
                    current: base,
                    delta: *delta,
                })?;
            values.insert(key.clone(), Value::Signed(result));
            Ok(Value::Signed(result))
        }
        Command::AllocateIdentity => {
            let identity = identities
                .allocate()
                .map_err(|_| StateError::IdentityExhausted)?;
            Ok(Value::Bytes(identity.as_bytes().to_vec()))
        }
        Command::Batch(commands) => {
            let mut staged_values = values.clone();
            let mut staged_identities = identities.clone();
            let mut results = Vec::with_capacity(commands.len());
            for command in commands {
                results.push(execute(
                    command,
                    &mut staged_values,
                    &mut staged_identities,
                )?);
            }
            *values = staged_values;
            *identities = staged_identities;
            Ok(Value::List(results))
        }
    }
}

fn option_as_value(value: Option<Value>) -> Value {
    match value {
        None => Value::List(Vec::new()),
        Some(value) => Value::List(vec![value]),
    }
}
