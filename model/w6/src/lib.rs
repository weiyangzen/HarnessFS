//! HarnessFS Wave-6 executable bounded finite-state model checker.
//!
//! Explicitly performs bounded finite-state model checking (NOT an unbounded
//! formal proof) across all 12 Wave-6 formal invariants defined in
//! `Docs/refactor/specs/verification_and_handoff_v2.md` §2, emits deterministic
//! `model_w6_certificate.json`, produces reproducible NDJSON counterexamples
//! under fault-injection mutations, and checks live C++ NDJSON traces.

#![forbid(unsafe_code)]

pub mod checker;
pub mod gf256;
pub mod json;
pub mod state;
pub mod trace;

pub const MODEL_W6_SCHEMA_VERSION: &str = "harnessfs.model_w6_certificate.v1";
pub const MODEL_W6_TRACE_SCHEMA_VERSION: &str = "harnessfs.w6_trace.v1";
pub const VERIFICATION_KIND: &str = "bounded_model_check";
pub const BOUNDED_CELLS: usize = 2;
pub const BOUNDED_VOTERS_PER_CELL: usize = 3;
pub const BOUNDED_MAX_DEPTH: usize = 14;
pub const BOUNDED_SEED: u64 = 20261215;

/// Canonical ordered list of all 12 Wave-6 formal invariants.
pub const ALL_W6_INVARIANTS: [&str; 12] = [
    "CanonicalSingleHistory",
    "AtomicRefSetPublication",
    "NoDanglingCommittedObject",
    "NoReachableObjectDeletion",
    "NoTombstoneResurrection",
    "NoApprovalReuseAcrossRevision",
    "CommutativeGF256ParityOfParities",
    "ExactProductStoppingSetBound",
    "NoPrematureSourceDeletionDuringRestripe",
    "StrictAppendQCompatibilityGuard",
    "SingleCanonicalNamespaceRangeOwner",
    "NoHotDurabilitySlaOverclaim",
];
