# Community failover history checker

`failover_history_matrix_test.cc` is the C++20 fault model. It emits the
bounded, text-only `HFS_FAILOVER_HISTORY_V1` interchange; no product object,
allocator, exception, or callback crosses the language boundary. This Rust
crate parses that interchange fail-closed and independently checks:

- all single-voter partitions in 2/2 CP, two storage voters plus an external
  witness, and ordinary three-voter Community modes;
- the exact eight-tick election/reconnection deadline after a quorum is
  available, including stopped-then-restored 2/2 operation;
- exact request-ID deduplication after a lost reply and a legal real-time
  linearization for every nonempty concurrent mutation history;
- refusal without state change for minority, stopped, callback-lost, and stale
  credential attempts; and
- denial of cached write access from callback loss until a clean reconnect.

The combined CTest `linearizability.community_failover` creates fresh history
files and passes them across this file-history boundary. The C++ and Rust unit
tests remain independently buildable in their language-specific profiles.
