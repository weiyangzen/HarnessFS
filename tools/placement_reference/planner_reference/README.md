# Plan-only placement reference

`hfs-planner-reference` is an independent Rust validation tool. It verifies the
frozen Python planner and test blobs, recomputes plan geometry and aggregate
capacity, and treats the Python JSON only as differential input. Its output is
calculation evidence, never authority to change membership, format devices,
place or repair data, promise service or HA, or claim runtime support.

From the repository root, a normal invocation is:

```sh
CARGO_TARGET_DIR=/tmp/hfs-planner-reference \
  cargo run --manifest-path tools/placement_reference/planner_reference/Cargo.toml -- \
  --nodes 4 --node-tb 2,2,2,8 --policy raid5
```

`--differential-json PATH` reads captured Python JSON instead of invoking the
planner. This exists for deterministic malformed-input and fixture testing. A
duplicate key, trailing JSON value, schema/type error, source hash mismatch, or
arithmetic disagreement is rejected with fail-closed support labels.

The profile pins the frozen inputs byte-for-byte: `tools/hfs_plan.py` is
SHA-256 `d18b3d9da5d149d2e2e28a7b5322190d275c4fcff87aecae3a4b2cb331510d3e`
and `tests/test_hfs_plan.py` is SHA-256
`481a09d9832bf1ba170815b8420daf1fe91bef08f6ef856ea4562941f055ead9`.
Neither blob is generated, copied, or modified by this profile.
