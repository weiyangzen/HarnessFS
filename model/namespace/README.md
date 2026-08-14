# HarnessFS deterministic namespace model

This crate is an independent reference model, not filesystem product code. It
models the single metadata state machine described by the HarnessFS design. A
run depends only on `NamespaceConfig` and its ordered `Request` values; it never
uses wall time, randomness, process hash order, or host error numbers.

## State and generation contract

Inode numbers and inode generations are independent monotonic counters and are
never reused. Every inode-bearing operation checks the complete `(ino,
generation)` handle. A missing or generation-mismatched handle returns `Stale`.
Each directory has a dentry generation incremented by every successful entry
mutation. A readdir cookie binds the directory handle, that generation, and the
last returned byte name; using it after a mutation returns `StaleCookie` rather
than silently skipping an entry. Names are opaque bytes, sorted bytewise, and
reject empty, slash, NUL, `.` and `..` forms.

Attributes carry a separate generation. `SetAttr` is a compare-and-swap against
that generation, so concurrent callers receive `Conflict`. Hard links update
`nlink`; directory hard links and nonempty directory removal are rejected.
`Rename` is one staged mutation and implements replacement, `NOREPLACE`, and
`EXCHANGE`, including cross-directory directory-link accounting and cycle
checks. Failed commands expose no partial state.

## Pins, quota, and retry contract

`Open` commits a monotonically numbered Raft-style pin. An unlinked inode is
retained until its final `Close`, then reclaimed; pin identifiers are never
reused. V1 quota accounting is intentionally explicit: each dentry directly in
a quota directory is charged the target inode's logical and raw bytes. A hard
link is another charge, unlink releases it, rename transfers it atomically, and
attribute size changes are admitted against every linked directory before any
state changes. Limits can be unlimited, but cannot be lowered below usage.

Every request is keyed by `(client identity, sequence)`. First application
returns `ApplyOutcome::Applied`; an identical retry returns
`ApplyOutcome::Retried` containing the exact cached `Response` (same response
identity, logical timestamp, status, and commit sequence) without advancing
state. Reusing the key for another operation returns
`ApplyError::ConflictingRetry`. Ordinary namespace errors, including stale and
quota results, are cached responses and retry identically.

The integration history in `tests/namespace_contract.rs` is nonempty for every
member of `OperationKind::ALL`. Its checked-in fixture freezes the declared
operation set and the success, stale, conflict, and retry result classes.
