# HarnessFS v2 Platform Foundation Blueprint

```yaml
blueprint_id: plt
role: platform
same_name_gantt: 01_Platform_Foundation_Gantt.md
stable_id_pattern: "^PLT-\\d{3}$"
```

> Single-writer platform blueprint owning promoted shared contracts, cryptography, crash-safe WAL, schemas v2, unified C11 FFI ABI v2, dependency-inversion ports (`PLT-011`), real fault/trace harness, and `harvest: true` binary compositions (`PLT-008`, `PLT-009`, `PLT-007`, `PLT-012`).
> Every product item strictly obeys `0 < est_loc <= budget <= 5000` (`additions + deletions` lineage-safe) grounded in measured `HarnessFS v0.1.0` LOC.

## Goal

Eliminate cross-cutting duplication (12 CRC32C copies, 10+ SHA-256 copies, 9 FNV-1a copies, 4 broken WALs, 4 inconsistent FFI ABIs, 35+ tangled cross-leaf C++ links, `ha <-> perf` cycle) and provide clean dependency-inversion ports + `harvest: true` binary assembly roots so all four domain leaves (`ha`, `perf`, `sec`, `ver`) build, link, and test independently.

## Checklist

- [ ] [PLT-000] Root `CMakeLists.txt`, Locked C++/Rust Dependencies (`OpenSSL3`/`RocksDB`/`libfuse3`/`libisal2`/`libblake3`/`liburing`), `DEFER` Ratchet & Dotfile Removal
  - layer: L0
  - scaffolding: true
  - owned_paths: CMakeLists.txt, tools/build/, src/build_smoke.cc, benchmarks/analysis/src/.lib.rs.gdtp68cb, verify/gates/PLT-000.sh
  - oracle: verify/gates/PLT-000.sh
  - tier: T0
  - budget: loc<3200
  - est_loc: 1800
  - estimate_basis: tools/build/ (813 nloc) + root CMakeLists + pinned OpenSSL3/RocksDB/libfuse3/libisal2/libblake3/liburing lock + build_smoke.cc removal & dotfile git-rm (~1800 changed LOC)
  - canon: [HFS-V01, HFS-SPEC, EXT-FUSE, B3-V33]
  - capability: [locked-cpp-rust-build]
  - resolves: [AUD-BUILD-02, AUD-BUILD-03, AUD-ARCH-06]
  - deliverables: Add top-level `CMakeLists.txt`; pin `OpenSSL` (3.x), `RocksDB` (pinned minor for Raft MVCC state machine), `libfuse3` (3-tier compile matrix: system `>= 3.14` baseline on Ubuntu 24.04 with conditional `3.17` passthrough / pinned static `3.18.2` `io_uring` feature probes), `libisal` (2.x), `libblake3`, and `liburing` in `tools/build/dependencies.v1.json` and enforce `LOCKED_DEPENDENCIES`; fix `HfsModule.cmake:219` `PUBLIC` transitive library propagation; remove `src/build_smoke.cc` & `build_smoke` from production build; install a `cmake_language(DEFER)` **ratchet allowlist** (banning any NEW `DEFER` immediately at L0 while allowlisting the 7 legacy paths until `SEC-008`/`PLT-012`/`SEC-007` delete them, hitting `0` in `M-040`/`M-050`); add `community-production` and `v2-refactor` profiles to `validation_registry.v1.json`; `git rm benchmarks/analysis/src/.lib.rs.gdtp68cb`.

- [ ] [PLT-010] Legacy `v0.1` Execution-Harness Teardown & Provenance Archival (5 `tools/harnessfs_*` Scripts)
  - layer: L0
  - teardown: true
  - depends_on: [PLT-000]
  - owned_paths: tools/harnessfs_execution_authority.py, tools/harnessfs_execution_controller.py, tools/harnessfs_execution_tick.sh, tools/harnessfs_loc_auditor.py, tools/harnessfs_task_finalize.py, tests/test_harnessfs_execution_controller.py, Docs/refactor/archive/legacy_v01_harness_provenance.md, verify/gates/PLT-010.sh
  - oracle: verify/gates/PLT-010.sh
  - tier: T0
  - budget: loc<1200
  - est_loc: 450
  - estimate_basis: teardown item archiving 37,820-line v0.1 harness scripts + 4,100-line controller test under git tag provenance + manifest/gate script (~450 hand-written LOC; governed by Master teardown DECIDE)
  - canon: [HFS-V01, B3-V33]
  - capability: [locked-cpp-rust-build]
  - resolves: [AUD-BUILD-03]
  - deliverables: Record immutable git-tag/blob provenance for all 5 `tools/harnessfs_*` scripts (including `tools/harnessfs_task_finalize.py`) and `tests/test_harnessfs_execution_controller.py`, then remove `/home/sansha/`-hardcoded legacy harness scripts from the product tree while keeping `tools/hfs_plan.py` and `tests/test_hfs_plan.py` 100% green.

- [ ] [PLT-001] Unified Hardware-Accelerated Cryptography & Checksum Platform (`hfs_crypto` + Rust `hfs-hash`)
  - layer: L1
  - depends_on: [PLT-000]
  - owned_paths: include/harnessfs/platform/crypto/, src/platform/crypto/, tests/cpp/platform/crypto/, verify/gates/PLT-001.sh
  - oracle: verify/gates/PLT-001.sh
  - tier: T0
  - budget: loc<4200
  - est_loc: 2900
  - estimate_basis: replaces 12 bit-by-bit crc32c + scalar blake3 (168 nloc) + 10 SHA-256 copies + OpenSSL EVP Ed25519/HKDF/CSPRNG/RAII zeroized keys + vectors/bench (~2900 non-blank LOC)
  - canon: [EXT-BLAKE3, EXT-ED25519, EXT-ISAL, EXT-TLS13]
  - capability: [crypto-primitives]
  - resolves: [AUD-PERF-07, AUD-SEC-06, AUD-SEC-08, AUD-BUILD-03]
  - deliverables: Single `hfs_crypto` C++20 module providing SSE4.2/ARMv8 hardware CRC32C (`>= 10 GB/s` on 4 MiB), SIMD BLAKE3-256 (`>= 3 GB/s` via locked `libblake3`), OpenSSL 3 EVP SHA-256/HMAC-SHA-256/HKDF-SHA-256/Ed25519 sign & verify, CSPRNG (`RAND_bytes`), `CRYPTO_memcmp`, and `SecretBuffer` calling `OPENSSL_cleanse` on destruction; shared Rust `hfs-hash` crate; static lint forbidding new local `crc32c`/FNV-1a/SHA-256 copies.

- [ ] [PLT-002] Unified Crash-Safe WAL, Atomic Checkpoint & Dual-Slot Superblock Engine (`hfs_wal`)
  - layer: L1
  - depends_on: [PLT-000, PLT-001]
  - owned_paths: include/harnessfs/platform/wal/, src/platform/wal/, tests/cpp/platform/wal/, verify/gates/PLT-002.sh
  - oracle: verify/gates/PLT-002.sh
  - tier: T0
  - budget: loc<4500
  - est_loc: 3200
  - estimate_basis: consolidates WAL/checkpoint/superblock mechanics from raft/core (969 nloc), store/index (602 nloc), locator/journal (950 nloc), snapshot (964 nloc) into one verified engine (~3200 non-blank LOC)
  - canon: [EXT-POSIX, EXT-BLAKE3, HFS-SPEC]
  - capability: [durable-wal-engine]
  - resolves: [AUD-HA-02, AUD-HA-03, AUD-PERF-10]
  - deliverables: Single crash-safe WAL/checkpoint library with mandatory `flock`, unconditional parent-dir `fsync` on create/rename, `O_NOFOLLOW | O_CLOEXEC`, CSPRNG temp names (`O_EXCL`) + startup `.tmp-*` orphan sweep, deterministic torn-tail EOF header/payload truncation + `fsync` (failing closed on mid-log corruption), `EINTR`-safe `pread`/`pwrite`, adaptive 50-200 us group-commit pipelining, hardware CRC32C+BLAKE3 framing, and A/B dual-slot fallback tolerating any single corrupt slot.

- [ ] [PLT-003] Frozen Format, Wire & Schema Contract v2 (Feature-Gated, Cross-Inode `HFMB` v2, Canonical `'HFVR'` v2, Authenticated Receipts)
  - layer: L1
  - depends_on: [PLT-001]
  - owned_paths: include/harnessfs/format/, schemas/, compatibility/, tests/cpp/format/, verify/gates/PLT-003.sh
  - oracle: verify/gates/PLT-003.sh
  - tier: T0
  - budget: loc<4400
  - est_loc: 3100
  - estimate_basis: include/harnessfs/format (974 nloc) + schemas (581 nloc) + compatibility (248 nloc) + HFMB v2 height/raft_seq + canonical HFVR v2 wire layout + golden vectors (~3100 non-blank LOC)
  - canon: [HFS-COMPAT, HFS-SPEC, EXT-BLAKE3, EXT-ED25519]
  - capability: [format-schema-v2]
  - resolves: [AUD-ARCH-05, AUD-HA-06, AUD-HA-09, AUD-VER-02, AUD-VER-04]
  - deliverables: Preserve v1.0/v1.1 decoders; add `required_format_features` bitmask to `PersistentHeader` v2 (`kFileVersionControlFeature = 1ULL << 1U`, `kJointConsensusFeature = 1ULL << 2U`); reserve distinct 4-byte magics (`HFVR` VersionRecord, `HFVH` cold `VersionHistoryBlock`, `HFSJ` Snapshot/Version journal, retiring colliding `'HFSM'`/`'HFSP'` reuse); extend `HFSC` Raft commands (`commit_version..snapshot_delete`, `overlay_fork_tree`, `joint_config`); freeze **`HFMB` v2** validating DAG acyclicity via `child.object_id != self_object_id`, strict tree height (`uint8_t height`: leaf=0, `child.height < block.height <= 16`), and cluster-wide `child.created_raft_sequence <= block.created_raft_sequence` (supporting cross-inode COW forks regardless of per-inode `data_generation` or `block_index`!); freeze fixed-width little-endian **`'HFVR'` v2** computing `version_id = BLAKE3("HFVR-ID-v2\0" || immutable_fields)` explicitly EXCLUDING mutable `label_count`/`pin_count`; define BLAKE3 `'HFSGCP'` v2 with `file_versions` + `open_version_pins` fences; add Ed25519 storage-node signature field to `DurableReceipt`; optimize `format::Writer` to single pre-reserved allocation and `PlacementMap` validator to `O(E log E)`.

- [ ] [PLT-004] Unified C11 Extension ABI v2 & Signed Dynamic Loader (`edition` + `control`/`io`/`repair` Hooks)
  - layer: L1
  - depends_on: [PLT-001, PLT-003, PLT-011]
  - owned_paths: include/harnessfs/edition/, include/harnessfs/extensions/, src/edition/, src/extensions/, tests/cpp/edition/, tests/cpp/extensions/, verify/gates/PLT-004.sh
  - oracle: verify/gates/PLT-004.sh
  - tier: T0
  - budget: loc<4500
  - est_loc: 3400
  - estimate_basis: src/edition (558 nloc) + src/extensions (2028 nloc) + unified C11 ABI v2 headers, PlacementResolver port decoupling, Ed25519 .so signature verifier & sanitizer/fuzz tests (~3400 non-blank LOC)
  - canon: [HFS-SPEC, HFS-EBP, EXT-ED25519]
  - capability: [ffi-abi-v2]
  - resolves: [AUD-ARCH-07, AUD-SEC-12, AUD-AGENT-02]
  - deliverables: Consolidate `HFS-C-0094/95/96` into `src/extensions/{control,io,repair}/`; decouple `extension_control_spi` from leaf `placement` by consuming `PlacementResolver` in `PLT-011` (eliminating `plt -> leaf` reverse dependency!); fix `decision.cc` dropped `topology_epoch` marshalling; enforce exact `struct_size ==` & `static_assert` layout checks across all 4 ABIs; eliminate UB `try/catch(...)` across `extern "C"`; replace self-defeating Community-bit-equality check in control SPI with safety-invariant verifier + watchdog deadline isolation; add Ed25519 code-signature verification on dynamic `.so` loading; remove hardcoded `2..4` checks outside `edition::admission`.

- [ ] [PLT-005] Real Multi-Process Cluster, `dm-flakey`/Power-Cut Tear, NetNS Partition & Live Model Trace Harness
  - layer: L1
  - depends_on: [PLT-000, PLT-001, PLT-002, PLT-003]
  - owned_paths: tests/harness/, model/, tests/linearizability/, verify/gates/PLT-005.sh
  - oracle: verify/gates/PLT-005.sh
  - tier: T0
  - budget: loc<4800
  - est_loc: 3500
  - estimate_basis: new multi-process cluster/dm-flakey/netns runner with exit-77 T1/T2 guard (~1800 nloc) + model/ live trace conformance & versioning/overlay ops (~1700 nloc, keeping existing 72 Rust tests green)
  - canon: [HFS-SPEC, EXT-RAFT, B3-V33]
  - capability: [cluster-test-harness]
  - resolves: [AUD-VERIF-01, AUD-VERIF-03]
  - deliverables: Reusable multi-process `hfsd` cluster spawner with TCP/netns partition controller (`tc`/`iptables`), random `SIGKILL` & sector-level `dm-flakey`/tear injector, strict exit-`77` (`UNQUALIFIED_ENV`, never `0`) enforcement when `T1`/`T2` tests run on unqualified hosts, structured client history recorder piped into `tests/linearizability/`, and live C++ trace-conformance adapter replaying real `hfsd` metadata/publication/version/overlay traces against `model/{core,namespace,publication,session,replay}`.

- [ ] [PLT-006] Unified Cluster Core Types, Epoch-Rotatable Authenticated `FileHandle`, `PosixAuthEnforcer` & `VersionShadowHook`
  - layer: L1
  - depends_on: [PLT-001, PLT-002, PLT-003]
  - owned_paths: include/harnessfs/platform/cluster/, src/platform/cluster/, tests/cpp/platform/cluster/, verify/gates/PLT-006.sh
  - oracle: verify/gates/PLT-006.sh
  - tier: T0
  - budget: loc<3500
  - est_loc: 2300
  - estimate_basis: canonical FileHandle with key_epoch dual-key HMAC rotation, ClusterStatus without hardcoded policy defaults, PosixAuthEnforcer (with supplementary groups), VersionShadowHook & ClusterControlClient (~2300 non-blank LOC)
  - canon: [HFS-SPEC, EXT-POSIX, EXT-ED25519]
  - capability: [cluster-core-types]
  - resolves: [AUD-ARCH-04, AUD-ARCH-05, AUD-SEC-09]
  - deliverables: Define canonical `FileHandle{cluster_id, key_epoch, ino, generation, hmac_sha256}` with dual-active-key online rotation (`rotate_handle_key`) eliminating static-key permanent compromise; define `PosixAuthEnforcer` accepting full `CallerIdentity{uid, gid, span<const gid_t> supplementary_groups}`; define `VersionShadowHook` and `ClusterControlClient`; remove hardcoded `policy="raid6"`, `cold="2+2"`, `hot="REP3"` struct defaults.

- [ ] [PLT-011] Dependency-Inversion Platform Ports, `BoundedQueueBudget`, Pre-Allocated `BufferPool` & `BackgroundSchedulerBudget`
  - layer: L1
  - depends_on: [PLT-001, PLT-002, PLT-003, PLT-006]
  - owned_paths: include/harnessfs/platform/ports/, src/platform/ports/, src/daemon/queues/, tests/cpp/platform/ports/, verify/gates/PLT-011.sh
  - oracle: verify/gates/PLT-011.sh
  - tier: T0
  - budget: loc<4200
  - est_loc: 2900
  - estimate_basis: pure-virtual C++20 DI port headers decoupling all 4 leaves + src/daemon/queues/ (210 nloc) + pre-allocated 4 MiB/1 MiB/16 KiB BufferPool, MemoryBudget & priority BackgroundSchedulerBudget (~2900 non-blank LOC)
  - canon: [HFS-SPEC, EXT-RAFT, EXT-TLS13, EXT-ISAL]
  - capability: [platform-di-ports]
  - resolves: [AUD-ARCH-01, AUD-ARCH-02, AUD-PERF-12, AUD-HA-08]
  - deliverables: Define pure-virtual C++20 ports in `include/harnessfs/platform/ports/` breaking ALL 35+ cross-leaf C++ link edges and the `ha <-> perf` cycle: `RpcTransportPort`/`RpcServerGatePort`, `RaftLogPort`/`MetadataStateMachinePort`/`QuorumProverPort`, `StorageTargetPort`/`SegmentStorePort`/`LocatorPort`, `CapabilityVerifierPort`/`ReceiptSignerPort`, `ErasureCodecPort`/`PlacementResolverPort`/`MetricsSinkPort`, `ManifestReaderPort`, and `QuotaReservePort`; move `src/daemon/queues/` here and implement pre-allocated slab `BufferPool`, process-wide `MemoryBudget` returning `ServiceErrc::overloaded` before heap allocation, and `BackgroundSchedulerBudget` enforcing Design Spec §7 strict priority ladder (`metadata > foreground > urgent_repair > scrub > coldifier > rebalance > cleaner/gc`) with per-device/per-NIC token buckets driven by foreground p99 feedback.

- [ ] [PLT-008] Harvested Minimal Live `hfsd` Server Binary Composition (Wave 2: mTLS + Raft + Disk Store + Repair)
  - layer: L2
  - harvest: true
  - depends_on: [PLT-006, PLT-011, ha#HA-001, ha#HA-002, ha#HA-003, ha#HA-004, ha#HA-009, sec#SEC-002, sec#SEC-003, sec#SEC-004, sec#SEC-008]
  - owned_paths: src/daemon/core/, tests/cpp/daemon/server/, verify/gates/PLT-008.sh
  - oracle: verify/gates/PLT-008.sh
  - tier: T1
  - budget: loc<3500
  - est_loc: 2200
  - estimate_basis: src/daemon/core/ (391 nloc) replaced with real networked hfsd server composition wiring mTLS RPC, Raft, disk store, repair, --memory-limit-bytes, --reactor-cores & sd_notify (~2200 non-blank LOC)
  - canon: [HFS-SPEC, EXT-RAFT, EXT-TLS13]
  - capability: [hfsd-binary-composition]
  - resolves: [AUD-ARCH-01, AUD-ARCH-02, AUD-HA-01, AUD-SEC-02]
  - deliverables: Replace `echo_dispatcher()` in `src/daemon/core/main.cc` with the live `hfsd` server binary injecting concrete `ha` and `sec` implementations into `PLT-011` ports: OpenSSL 3 mTLS 1.3 TCP listener, networked multi-voter Raft service, authenticated disk-backed segment + HOT/COLD storage RPC server, repair/cleaner/rebalance coordinator, hardened concurrent join endpoint (explicitly started post-`main()` only on `--server`), `--memory-limit-bytes` (default 25% RAM) + `--reactor-cores` NUMA-local pinning, and `sd_notify(READY=1)`.

- [ ] [PLT-009] Harvested Complete `hfsd` Daemon & Distributed FUSE3 + Versioning Mount Composition (Wave 4)
  - layer: L4
  - harvest: true
  - depends_on: [PLT-008, ha#HA-005, ha#HA-006, ha#HA-007, ha#HA-010, perf#PERF-001, perf#PERF-002, perf#PERF-003, perf#PERF-004, perf#PERF-005, sec#SEC-005, ver#VER-001, ver#VER-002, ver#VER-003, ver#VER-004, ver#VER-005, ver#VER-006, ver#VER-008]
  - owned_paths: src/daemon/core/main.cc, src/daemon/mount_assembly/, tests/cpp/daemon/mount/, verify/gates/PLT-009.sh
  - oracle: verify/gates/PLT-009.sh
  - tier: T1
  - budget: loc<3800
  - est_loc: 2500
  - estimate_basis: complete hfsd binary wiring distributed FUSE3 mount (PERF-001..005), PosixAuthEnforcer (SEC-005), unified MVCC+Versioning+GC v2+ShadowTree (VER-001..008), DR/upgrade & Prometheus endpoint (~2500 non-blank LOC)
  - canon: [HFS-SPEC, EXT-FUSE, EXT-POSIX]
  - capability: [hfsd-binary-composition]
  - resolves: [AUD-ARCH-01, AUD-ARCH-02, AUD-PERF-02, AUD-VER-01, AUD-VER-06]
  - deliverables: Wire full `hfsd --mount` and `hfsd --server` composition in `src/daemon/core/main.cc` & `src/daemon/mount_assembly/`: connect `LowLevelMount` (`PERF-001`) + 3-tier passthrough/`io_uring` (`PERF-002`) + async hedged reads (`PERF-003`) + cached ISA-L/coldifier (`PERF-004`) + `PlacementResolver`/`metrics::Registry` (`PERF-005`) + `PosixAuthEnforcer` (`SEC-005`) + unified RocksDB Raft MVCC + `VersionCatalog` + `HFSGCP` v2 + `.hfs/` `VersionShadowHook` (`VER-001..008`) + DR/upgrade services (`HA-005..010`); verify >=95% of C++ modules are actively linked and reachable in `hfsd`/`hfs`.

- [ ] [PLT-007] Harvested Control-Plane Consolidation & Safe Subprocess/Device Orchestration
  - layer: L4
  - harvest: true
  - depends_on: [PLT-006, PLT-009, ha#HA-005, ha#HA-006, ha#HA-007, ha#HA-010, perf#PERF-005, sec#SEC-006, sec#SEC-008, ver#VER-006]
  - owned_paths: src/control/, include/harnessfs/control/, tests/cpp/control/, verify/gates/PLT-007.sh
  - oracle: verify/gates/PLT-007.sh
  - tier: T1
  - budget: loc<3800
  - est_loc: 2600
  - estimate_basis: src/control core/status/extensions excluding HFS-C-0035/39 (1850 nloc) consolidated onto mTLS RPC control client + safe execve paths (~2600 changed LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, EXT-POSIX]
  - capability: [unified-operator-cli]
  - resolves: [AUD-ARCH-04, AUD-ARCH-06, AUD-SEC-10]
  - deliverables: Consolidate `src/control/extensions/HFS-C-00{36,37,87}/` into domain `src/control/`; eliminate `HFS_HFSD` arbitrary binary exec & `execlp("fusermount3")` PATH hijack (use fixed trusted absolute paths + `execve`); enforce `init` `PENDING` state until 2-node quorum commit; wire real mTLS control RPCs for `status` (`metrics::render_status`), `explain`, `disk add/replace`, `policy get/set`, `scrub`/`fsck`, `backup`/`restore`/`force-new-cluster`/`recover-quorum`, `upgrade`, `migrate-v01-to-v2`, `security rotate-ca/revoke-issuer/rotate-handle-key`, `version *`, and `snapshot *`.

- [ ] [PLT-012] Harvested Unified Operator CLI (`hfs`), Machine-Readable `--json` Agent Interface & README/Quickstart Truthfulness
  - layer: L4
  - harvest: true
  - depends_on: [PLT-007, sec#SEC-008, ver#VER-006]
  - owned_paths: src/cli/, tests/cpp/cli/, README.md, Docs/quickstart/, verify/gates/PLT-012.sh
  - oracle: verify/gates/PLT-012.sh
  - tier: T1
  - budget: loc<3800
  - est_loc: 2700
  - estimate_basis: src/cli (1199 nloc) consolidated out of 6 HFS-C-00XX DEFER dirs + new CLI subcommands (--json agent output, version/snapshot/explain/disk/policy/recover-quorum/security/migrate) + README/quickstart verification (~2700 changed LOC)
  - canon: [HFS-SPEC, EXT-POSIX]
  - capability: [unified-operator-cli]
  - resolves: [AUD-ARCH-04, AUD-ARCH-06, AUD-VER-06, AUD-AGENT-01]
  - deliverables: Consolidate all 6 `src/cli/extensions/HFS-C-00XX/` DEFER folders into `src/cli/`; expose every real control-plane command (`init`, `join --token-file`, `mount`/`unmount`, `status`, `explain`, `disk`, `policy`, `scrub`, `fsck`, `backup`, `restore`, `force-new-cluster`, `recover-quorum`, `upgrade`, `migrate-v01-to-v2`, `security rotate-ca|revoke-issuer|rotate-handle-key`, `version list|stat|cat|diff|checkpoint|pin|unpin|tag|untag|branch|checkout|restore|fork|policy|prune`, `snapshot create|list|stat|delete|diff|restore`) with deterministic `--json` output for agent/MCP orchestrators (preserving zero extra daemons and zero shipped Python); verify every command in `README.md` and `Docs/quickstart/community.md` verbatim in CI.

## Decisions

- DECIDE di_ports_and_harvest_binaries=PLT-011_plus_PLT-008_PLT-009_PLT-007_PLT-012 because composing `hfsd` inside leaf `ha` violates `leaf ↛ leaf` and `L2 < L3/L4` ordering, while pure-virtual ports in `PLT-011` break all 35+ cross-leaf C++ link edges and the `ha <-> perf` cycle cleanly.
- DECIDE legacy_defer_ratchet=allowlist_7_paths_at_L0_zero_at_M040 because banning `cmake_language(DEFER)` instantaneously at L0 breaks existing `SEC-008`/`PLT-012`/`SEC-007` modules before they are consolidated in L2/L4/L5.
- DECIDE libfuse3_packaging_matrix=3_tier_runtime_probe_over_ubuntu2404_base because Ubuntu 24.04 ships Linux 6.8 + `libfuse3 3.14`; compiling with conditional `3.17` passthrough / pinned static `3.18.2` `io_uring` feature probes guarantees clean `.deb` installs on Ubuntu 24.04 while unlocking Tier-B/C fast paths on Linux 6.9+/6.14+.
