# HarnessFS deterministic model core

This crate is an independent-model utility, not a filesystem implementation.
It gives later history and state-machine models a replay substrate whose output
does not depend on process hash seeds, wall time, locale, architecture, or
thread scheduling.

## Replay contract

A fresh `Kernel` is defined entirely by `KernelConfig`: a 128-bit identity seed,
the first logical timestamp, and a nonzero timestamp step. Each previously
unseen `(client identity, sequence)` consumes one timestamp and one response
identity. Allocated identities never use the reserved all-zero value. Repeating
the same request returns the stored response byte for byte without advancing
either source. Reusing that request identity for different command bytes fails
as `ApplyError::ConflictingRetry`.

Commands operate on a byte-keyed `BTreeMap`. `Batch` stages both values and the
identity allocator, so a rejected child has no partial effects. Command-level
failures are cached `ResponseStatus::Rejected` values; infrastructure failures
such as an exhausted response-identity counter leave the complete kernel
unchanged.

## Binary contract

Every public envelope starts with a distinct four-byte ASCII magic followed by
a big-endian `u16` version:

| Type | Magic | Version |
|---|---|---:|
| `Value` | `HFCV` | 1 |
| `Command` | `HFCC` | 1 |
| `Request` | `HFCR` | 1 |
| `Response` | `HFCP` | 1 |
| `Kernel` state | `HFCS` | 1 |

Integers and collection lengths are fixed-width big-endian values. Maps and
response-cache entries are encoded in strict byte order. Text must be UTF-8;
floating-point values are intentionally absent. A decoder rejects unknown
tags, duplicate or unordered keys, invalid booleans or UTF-8, trailing bytes,
truncation, invalid fields, configured resource-limit violations, and every
unsupported version. No decoder accepts and normalizes a second representation
of the same value.

The fixtures in `tests/fixtures/model/core` freeze representative command and
empty-state bytes. `cargo test --manifest-path model/core/Cargo.toml --locked
--offline` exercises deterministic independent runs, stable retry identities,
transaction rollback, snapshot continuation, terminal counter behavior, and
malformed/version-incompatible inputs.
