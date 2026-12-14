# HarnessFS v2 Platform Foundation Blueprint

```yaml
blueprint_id: plt
role: platform
same_name_gantt: 01_Platform_Foundation_Gantt.md
stable_id_pattern: "^PLT-\\d{3}$"
```

> Single-writer platform blueprint owning promoted shared contracts, cryptography, crash-safe WAL, schemas v2/v2.1, unified C11 FFI ABI v2, 8 cohesive dependency-inversion ports (`PLT-011`/`PLT-013`), neutral scale-admission adapter (`PLT-018`), real fault/trace harness, and `harvest: true` binary compositions (`PLT-008`, `PLT-009`, `PLT-007`, `PLT-012`, `PLT-016`, optional `PLT-017`).
> Every product item strictly obeys `0 < est_loc <= budget < 5000` (`additions + deletions` cumulative lineage-safe, max planned budget `4,999`, zero deletion waivers!) grounded in measured `HarnessFS v0.1.0` LOC.

## Goal

Eliminate cross-cutting duplication (12 CRC32C copies, 10+ SHA-256 copies, 9 FNV-1a copies, 4 broken WALs, 4 inconsistent FFI ABIs, 32 baseline cross-leaf includes, `ha <-> perf` cycle) and provide clean dependency-inversion ports + `harvest: true` binary assembly roots so all six domain leaves (`ha`, `perf`, `sec`, `ver`, `git`, `mesh`) build, link, and test independently across the two shipped executables (`hfsd` + `hfs`).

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
  - deliverables: Add top-level `CMakeLists.txt`; pin `OpenSSL` (3.x), statically linked `RocksDB`, statically linked `libfuse3 3.18.2` (with clean runtime probes for Linux `6.8`/`6.9+`/`6.14+` Tier-A/B/C), `libisal` (2.x), statically linked `libblake3`, and `liburing` in `tools/build/dependencies.v1.json` and enforce `LOCKED_DEPENDENCIES`; fix `HfsModule.cmake:219` `PUBLIC` transitive library propagation; remove `src/build_smoke.cc` & `build_smoke` from production build; install a `cmake_language(DEFER)` **ratchet allowlist of the exact 9 legacy paths** (`6` in `src/cli/extensions/`, `1` in `src/control/extensions/HFS-C-0039/`, `1` in `tests/model/namespace/conformance/`, `1` in `tools/release/reproduce/`) banning any NEW `DEFER` at L0, hitting `<= 1` (`0` in `src/`) at `M-040`, and `0` repo-wide at `M-050`; add `tools/build/verify_module_boundaries.py` per `specs/verification_and_handoff_v2.md` §1; add `community-production` and `v2-refactor` profiles to `validation_registry.v1.json`; `git rm benchmarks/analysis/src/.lib.rs.gdtp68cb`.

- [ ] [PLT-010] Legacy `v0.1` Execution-Harness Entry-Point Deactivation & Inert-Archive Quarantine (`< 600` Changed Lines, Zero 41k-Line Deletion Waiver)
  - layer: L0
  - depends_on: [PLT-000]
  - owned_paths: tools/harnessfs_execution_tick.sh, tools/harnessfs_execution_controller.py, Docs/refactor/archive/legacy_v01_harness_provenance.md, Docs/refactor/archive/inert_archive_manifest.json, verify/gates/PLT-010.sh
  - oracle: verify/gates/PLT-010.sh
  - tier: T0
  - budget: loc<1200
  - est_loc: 540
  - estimate_basis: entry-point deactivation of both tick shell script and Python controller __main__ dispatch + SHA-256 blob-pinned inert-archive exclusion manifest (~540 cumulative changed lines, strictly <5000 without deleting 41,783 lines!)
  - canon: [HFS-V01, HFS-SPEC, B3-V33]
  - capability: [locked-cpp-rust-build]
  - resolves: [AUD-BUILD-03]
  - deliverables: Strictly obey Design Spec §0's immutable `<5000` cumulative changed-line law (which counts deletions and forbids teardown waivers): deactivate BOTH `tools/harnessfs_execution_tick.sh` AND the executable `if __name__ == "__main__":` CLI dispatch of `tools/harnessfs_execution_controller.py` (failing closed immediately with exit `2` so zero direct execution entry point remains, `V21-GRILL-R3-C41`); record exact immutable git-blob SHA-256 hashes in `Docs/refactor/archive/inert_archive_manifest.json` so `SEC-001` verifies immutable blob identity BEFORE honoring archival exclusion of the 5 historical `tools/harnessfs_*` scripts and controller test from CMake builds, `.deb` packaging, and active scans, while keeping `tools/hfs_plan.py` and `tests/test_hfs_plan.py` 100% green.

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
  - deliverables: Freeze uniform **little-endian** v2 schemas per `Docs/refactor/specs/wire_and_ports_v2.md` (preserving read-only v1.0/v1.1 decoders): 4-bit Community feature registry (`0x0F`: `kBaseV11Feature`, `kFileVersionControlFeature`, `kJointConsensusFeature`, `kAuthenticatedReceiptV2Feature`); `HFSP` v2.0 (124 B) + `HFSR` v2.0 (224 B Ed25519-signed `DurableReceipt`); distinct 4-byte magics `'HFVR'` (exact 236 B fixed immutable VersionRecord including explicit `reserved_zero[28]`, excluding mutable `label_count`/`pin_count`), `'HFVH'` (cold `VersionHistoryBlock`), and `'HFGP'` v2.0 (192 B fixed BLAKE3 GC proof with 6 fences, retaining read-only 8-byte `'HFSGCP'` v1 decoder, eliminating `'HFSM'`/`'HFSP'` collisions and unused `'HFSJ'`); **`HFMB` v2** validated purely via strict tree height (`leaf=0`, `child.height < block.height <= 16`) and sorted non-overlapping ranges; all 18 v2 `HFSC` Raft commands (`10..27`: `commit_version..release_version_pin` incl. `rotate_ca`, `revoke_issuer`, `rotate_handle_key`, `open_version_pin`, `release_version_pin`); single-allocation `format::Writer` and `O(E log E)` `PlacementMap` validator.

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
  - deliverables: Consolidate `HFS-C-0094/95/96` into `src/extensions/{control,io,repair}/`; decouple `extension_control_spi` from leaf `placement` by consuming `PlacementResolverPort` in `PLT-011` (eliminating `plt -> leaf` reverse dependency!); fix `decision.cc` dropped `topology_epoch` marshalling; define a neutral fail-safe C11 ABI v2 retention-policy hook (`hfs_retention_policy_v2`, `V21-GRILL-R2-85`) for Community compatibility testing; enforce exact `struct_size ==` & `static_assert` layout checks across all ABIs; eliminate UB `try/catch(...)` across `extern "C"`; replace self-defeating Community-bit-equality check in control SPI with safety-invariant verifier + watchdog deadline isolation; add Ed25519 code-signature verification on dynamic `.so` loading; remove hardcoded `2..4` checks outside `edition::admission`.

- [ ] [PLT-005] Real Multi-Process Cluster, `dm-flakey`/Power-Cut Tear, NetNS Partition & Live Model Trace Harness
  - layer: L1
  - depends_on: [PLT-000, PLT-001, PLT-002, PLT-003]
  - owned_paths: tests/harness/, model/, tests/model/, tests/linearizability/, verify/gates/PLT-005.sh
  - oracle: verify/gates/PLT-005.sh
  - tier: T0
  - budget: loc<4800
  - est_loc: 3500
  - estimate_basis: new multi-process cluster/dm-flakey/netns runner with exit-77 T1/T2 guard (~1800 nloc) + model/ live NDJSON trace conformance & tests/model/ DEFER cleanup (~1700 nloc, keeping existing 72 Rust tests green)
  - canon: [HFS-SPEC, EXT-RAFT, B3-V33]
  - capability: [cluster-test-harness]
  - resolves: [AUD-VERIF-01, AUD-VERIF-03]
  - deliverables: Reusable multi-process `hfsd` cluster spawner with TCP/netns partition controller (`tc`/`iptables`), random `SIGKILL` & sector-level `dm-flakey`/tear injector enforcing all anti-gaming rules in `specs/verification_and_handoff_v2.md` §2 (exit `77` on unqualified hosts, `>= 3` live PIDs + `ss -tnp` `ESTAB` sockets, zero `nfs`/`mdadm`/`losetup` mounts), structured client history recorder piped into `tests/linearizability/`, live C++ NDJSON trace-conformance adapter replaying real `hfsd` traces against `model/{core,namespace,publication,session,replay}`, and removal of legacy `cmake_language(DEFER)` in `tests/model/namespace/conformance/hfs-module.cmake`.

- [ ] [PLT-006] Unified Cluster Core Types, 72-Byte Epoch-Rotatable `FileHandle` HMAC, `PosixAuthEnforcer` & `VersionShadowHook`
  - layer: L1
  - depends_on: [PLT-001, PLT-002, PLT-003]
  - owned_paths: include/harnessfs/platform/cluster/, src/platform/cluster/, tests/cpp/platform/cluster/, verify/gates/PLT-006.sh
  - oracle: verify/gates/PLT-006.sh
  - tier: T0
  - budget: loc<3500
  - est_loc: 2300
  - estimate_basis: canonical 72B LE EncodedHandle with HKDF domain subkeys & key_epoch rotation, CapacitySnapshot, ClusterStatus without hardcoded policy defaults, PosixAuthEnforcer & VersionShadowHook (~2300 non-blank LOC)
  - canon: [HFS-SPEC, EXT-POSIX, EXT-ED25519]
  - capability: [cluster-core-types]
  - resolves: [AUD-ARCH-04, AUD-ARCH-05, AUD-SEC-09]
  - deliverables: Define canonical 72-byte little-endian `EncodedHandle{cluster_id:16, key_epoch:u64, ino:u64, generation:u64, hmac_sha256:32}` (`specs/wire_and_ports_v2.md` §2) with HKDF-SHA-256 domain subkeys (`"HFS-FH-v2"`, `"HFS-DC-v2"`, `"HFS-DR-v2"`) and dual-active `key_epoch` rotation; define `CapacitySnapshot` (breaking `metrics -> client_statfs`), `PosixAuthEnforcer` over full `CallerIdentity{uid, gid, supplementary_groups}`, `VersionShadowHook`, and `ClusterControlClient`; remove hardcoded `policy="raid6"`, `cold="2+2"`, `hot="REP3"` struct defaults.

- [ ] [PLT-011] Eight Cohesive Dependency-Inversion Platform Ports, `BoundedQueueBudget`, Pre-Allocated `BufferPool` & `BackgroundSchedulerBudget`
  - layer: L1
  - depends_on: [PLT-001, PLT-002, PLT-003, PLT-006]
  - owned_paths: include/harnessfs/platform/ports/, src/platform/ports/, src/daemon/queues/, tests/cpp/platform/ports/, verify/gates/PLT-011.sh
  - oracle: verify/gates/PLT-011.sh
  - tier: T0
  - budget: loc<4200
  - est_loc: 2700
  - estimate_basis: 8 cohesive pure-virtual C++20 DI ports per specs/wire_and_ports_v2.md §5 + src/daemon/queues/ (210 nloc) + pre-allocated BufferPool, MemoryBudget & BackgroundSchedulerBudget (~2700 non-blank LOC)
  - canon: [HFS-SPEC, EXT-RAFT, EXT-TLS13, EXT-ISAL]
  - capability: [platform-di-ports]
  - resolves: [AUD-ARCH-01, AUD-ARCH-02, AUD-PERF-12, AUD-HA-08]
  - deliverables: Define the **8 cohesive coarse-grained C++20 ports** in `include/harnessfs/platform/ports/` (`specs/wire_and_ports_v2.md` §5: `RpcTransportPort`, `RaftLogPort`, `MetadataStateMachinePort`, `StorageTargetPort`, `CapabilityAuthPort`, `ErasureCodecPort`, `PlacementResolverPort`, `MetricsAndBudgetPort`, including `ManifestReaderPort` view) breaking all 35+ cross-leaf links & `ha <-> perf` cycle (including ONLY stdlib/`format/`/`platform/crypto/`/`platform/cluster/`); move `src/daemon/queues/` here and implement pre-allocated slab `BufferPool`, process-wide `MemoryBudget` returning `ServiceErrc::overloaded` before allocation, and `BackgroundSchedulerBudget` enforcing Design Spec §7 strict priority ladder (`metadata > foreground > urgent_repair > scrub > coldifier > rebalance > cleaner/gc`).

- [ ] [PLT-008] Harvested Minimal Live `hfsd` Server Binary Composition (Wave 2: mTLS + Raft + Disk Store + Codec/Placement/Metrics + Repair)
  - layer: L2
  - harvest: true
  - depends_on: [PLT-006, PLT-011, ha#HA-001, ha#HA-002, ha#HA-003, ha#HA-004, ha#HA-009, perf#PERF-004, perf#PERF-005, sec#SEC-002, sec#SEC-003, sec#SEC-004, sec#SEC-006, sec#SEC-008]
  - owned_paths: src/daemon/core/, tests/cpp/daemon/server/, verify/gates/PLT-008.sh
  - oracle: verify/gates/PLT-008.sh
  - tier: T1
  - budget: loc<3600
  - est_loc: 2350
  - estimate_basis: src/daemon/core/ (391 nloc) replaced with real networked hfsd server wiring mTLS RPC, Raft, disk store, codec/placement/metrics, Wave-2 minimal bootstrap metadata/quota/manifest adapters & sd_notify (~2350 non-blank LOC)
  - canon: [HFS-SPEC, EXT-RAFT, EXT-TLS13]
  - capability: [hfsd-binary-composition]
  - resolves: [AUD-ARCH-01, AUD-ARCH-02, AUD-HA-01, AUD-SEC-02]
  - deliverables: Replace `echo_dispatcher()` in `src/daemon/core/main.cc` with the live Wave-2 `hfsd` server binary injecting concrete `ha`, `perf#PERF-004/005`, and `sec` implementations into `PLT-011` ports (plus minimal Wave-2 in-process bootstrap adapters for `MetadataStateMachinePort`/`QuotaReservePort`/`ManifestReaderPort` replaced by `VER-001..008` in `PLT-009` at L4): OpenSSL 3 mTLS 1.3 TCP listener, networked multi-voter Raft service, disk-backed segment + HOT/COLD storage RPC server, repair/cleaner/rebalance coordinator, hardened concurrent join endpoint (started explicitly only in `--server` mode), `--memory-limit-bytes` (default 25% RAM) + `--reactor-cores` NUMA pinning, and `sd_notify(READY=1)`.

- [ ] [PLT-009] Harvested Complete `hfsd` Daemon & Distributed FUSE3 + Versioning Mount Composition (Wave 4)
  - layer: L4
  - harvest: true
  - depends_on: [PLT-008, ha#HA-005, ha#HA-006, ha#HA-007, ha#HA-010, perf#PERF-001, perf#PERF-002, perf#PERF-003, sec#SEC-005, ver#VER-001, ver#VER-002, ver#VER-003, ver#VER-004, ver#VER-005, ver#VER-006, ver#VER-008]
  - owned_paths: src/daemon/core/main.cc, src/daemon/mount_assembly/, tests/cpp/daemon/mount/, verify/gates/PLT-009.sh
  - oracle: verify/gates/PLT-009.sh
  - tier: T1
  - budget: loc<3800
  - est_loc: 2500
  - estimate_basis: complete hfsd binary wiring distributed FUSE3 mount (PERF-001..003), PosixAuthEnforcer (SEC-005), unified RocksDB MVCC+Versioning+GC v2+ShadowTree (VER-001..008), DR/upgrade & Prometheus endpoint (~2500 non-blank LOC)
  - canon: [HFS-SPEC, EXT-FUSE, EXT-POSIX]
  - capability: [hfsd-binary-composition]
  - resolves: [AUD-ARCH-01, AUD-ARCH-02, AUD-PERF-02, AUD-VER-01, AUD-VER-06]
  - deliverables: Wire full `hfsd --mount` and `hfsd --server` composition replacing Wave-2 bootstrap adapters with full RocksDB 9-CF MVCC + `VersionCatalog` + `HFGP` v2 + `.hfs/` `VersionShadowHook` (`VER-001..008`), `LowLevelMount` (`PERF-001`) + 3-tier passthrough/`io_uring` (`PERF-002`) + async hedged reads (`PERF-003`) + `PosixAuthEnforcer` (`SEC-005`) + DR/upgrade (`HA-005..010`); verify >=95% of C++ modules are actively linked and reachable in `hfsd`/`hfs`.

- [ ] [PLT-007] Harvested Control-Plane Consolidation & Safe Subprocess/Device Orchestration
  - layer: L4
  - harvest: true
  - depends_on: [PLT-006, PLT-009, ha#HA-005, ha#HA-006, ha#HA-007, ha#HA-009, ha#HA-010, perf#PERF-005, sec#SEC-006, sec#SEC-008, ver#VER-006]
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

- [ ] [PLT-012] Harvested Unified Operator CLI (`hfs`), Machine-Readable `hfs --json` Agent Interface & README/Quickstart Truthfulness
  - layer: L4
  - harvest: true
  - depends_on: [PLT-007, sec#SEC-008, ver#VER-006]
  - owned_paths: src/cli/, tests/cpp/cli/, README.md, Docs/quickstart/, verify/gates/PLT-012.sh
  - oracle: verify/gates/PLT-012.sh
  - tier: T1
  - budget: loc<3800
  - est_loc: 2700
  - estimate_basis: src/cli (1199 nloc) consolidated out of 6 HFS-C-00XX DEFER dirs + new CLI subcommands (hfs.cli.v2 --json envelope, version/snapshot/explain/disk/policy/recover-quorum/security/migrate) + README verification (~2700 changed LOC)
  - canon: [HFS-SPEC, EXT-POSIX]
  - capability: [unified-operator-cli]
  - resolves: [AUD-ARCH-04, AUD-ARCH-06, AUD-VER-06, AUD-AGENT-01]
  - deliverables: Consolidate all 6 `src/cli/extensions/HFS-C-00XX/` DEFER folders into `src/cli/`; expose every real control-plane command with canonical `hfs.cli.v2` `--json` envelope and fixed exit codes (`0/2/3/4/5/77`) per `specs/verification_and_handoff_v2.md` §3.1 (zero extra daemons, zero shipped Python); verify every command in `README.md` and `Docs/quickstart/community.md` verbatim in CI.

- [ ] [PLT-013] Wave-6 Feature Registry (`bits 4..8`), Canonical v2.1 Wire Schemas (`HFGP` v2.1 / `HFWR` / `HFMX` / `HFRC` / `HFRE` / `HFSL` / `HFDT` / `HFCM` / `HFEV`) & Scoped Authority/Reconciliation Ports
  - layer: L6
  - depends_on: [top#M-055, PLT-003, PLT-011]
  - owned_paths: include/harnessfs/format/w6/, include/harnessfs/platform/ports/w6/, schemas/w6/, tests/cpp/platform/w6_wire/, verify/gates/PLT-013.sh
  - oracle: verify/gates/PLT-013.sh
  - tier: T0
  - budget: loc<4400
  - est_loc: 3150
  - estimate_basis: exact byte-offset schemas (HFGP v2.1 320B + TaggedQuorumCert, HFWR 264B, HFMX 236B, HFRC 272B, HFRE 344B, HFSL 312B, HFSC opcodes, neutral Forge-Mesh DTOs) + single-field mutation golden vectors (~3150 non-blank LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, EXT-GIT, EXT-FROST, EXT-MDS]
  - capability: [format-schema-v2, platform-di-ports, certified-root-txn, authority-scopes]
  - deliverables: Extend the 8 cohesive `PLT-011` ports with versioned Wave-6 subinterfaces (`CertifiedAuthorityPort`, `CertifiedRootTxnV2` + `ApplyBundle` prepositioning, `AuthorityScope`, wide-layout descriptor, pack/merge/DKG budgets, and neutral Forge–Mesh reconciliation DTOs `RecoveryHead`, `VerifiedImportClosure`, `ImportDisposition`, `MergeProposal` per `specs/wire_and_ports_v2.md` §5); register Wave-6 feature implication lattice (`bits 4..8`, `supported`/`negotiated`/`committed`/`required` masks), exact `HFSC` opcodes (`0x0100..0x023F`, unassigned holes fail closed), and exact little-endian schemas for `HFGP` v2.1 (`320 B` + `QuorumCertV21`), `HFWR` (`264 B`), `HFMX` (`236 B`), `HFRC` (`272 B` unsigned body -> `fork_id`), `HFRE` (`344 B`), `HFSL` (`312 B`, unique magic!), `HFDT`, `HFCM`, and `HFEV` with positive & single-field-mutation negative golden vectors.

- [ ] [PLT-014] Wave-6 Locked Build Dependencies, Multilingual Depfile/Cargo/AST Boundary Verifier & Qualification-Profile Validator
  - layer: L6
  - depends_on: [top#M-055, PLT-000, PLT-003]
  - owned_paths: CMakeLists.txt, tools/build/verify_module_boundaries.py, tools/build/dependencies.v1.json, tools/build/w6/, tests/build/w6/, verify/gates/PLT-014.sh
  - oracle: verify/gates/PLT-014.sh
  - tier: T0
  - budget: loc<3900
  - est_loc: 2550
  - estimate_basis: locked Wave-6 deps (zlib/hardened SHA-1/FROST RFC 9591/GF16), multilingual C++/depfile/Cargo/Python AST boundary verifier with longest-prefix classification + validator consuming M-055's frozen qualification_profiles.json (~2550 non-blank LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, B3-V33]
  - capability: [locked-cpp-rust-build]
  - deliverables: Lock Wave-6 third-party dependencies in `tools/build/dependencies.v1.json` (pinned reviewed FROST RFC 9591 library, collision-detecting hardened SHA-1, `zlib` for Git packs, rejecting `catid/leopard` for low-rate geometries); extend `tools/build/verify_module_boundaries.py` with longest-component-prefix architectural ownership, resolved compiler depfiles (`-MD`/`-MF`), offline `cargo metadata`, and Python AST import auditing covering `src/git/*` & `src/mesh/*`; validate signatures & schemas of `M-055`'s frozen `compatibility/w6/qualification_profiles.json` (`V21-GRILL-R3-C04`).

- [ ] [PLT-015] Wave-6 Extended Rust Formal Model (13 Invariants + Finite Bounded `N=4, K=2` Dual-Island Model Check) & Multi-Island Fault Harness
  - layer: L6
  - depends_on: [PLT-013, PLT-014, PLT-005]
  - owned_paths: model/w6/, tests/harness/w6/, tests/linearizability/w6/, verify/gates/PLT-015.sh
  - oracle: verify/gates/PLT-015.sh
  - tier: T0
  - budget: loc<4100
  - est_loc: 2700
  - estimate_basis: model/w6/ Rust state machine verifying all 13 formal invariants on bounded N=4, K=2 dual-island state space (coverage counters + counterexample traces) + multi-island fault harness (~2700 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-FROST, B3-V33]
  - capability: [cluster-test-harness, certified-root-txn, authority-scopes]
  - deliverables: Model all 13 Wave-6 formal invariants (`specs/verification_and_handoff_v2.md` §2) in `model/w6/` over an explicit finite state space (`N=4, K=2` dual-island exploration with symmetry reduction, bounded step depth, visited-state coverage counters, and reproducible counterexample traces); extend `tests/harness/w6/` with multi-island TCP/netns partition & `dm-flakey` orchestrators enforcing exit `77` outside `T1`/`T2+`.

- [ ] [PLT-018] Wave-6 Neutral Scale-Admission (`kMaximumNodes` Lift), Wide-Committee Entitlement & Continuity-Preserving Paged Roster Adapter
  - layer: L6
  - depends_on: [top#M-055, PLT-004, PLT-013, PLT-014]
  - owned_paths: include/harnessfs/edition/w6/, src/edition/w6/, tests/cpp/edition/w6/, verify/gates/PLT-018.sh
  - oracle: verify/gates/PLT-018.sh
  - tier: T0
  - budget: loc<3600
  - est_loc: 2350
  - estimate_basis: versioned Wave-6 representability validator bypassing legacy 256/1024 ceilings (tested at 257 nodes & 1,025 devices), wide-committee capability gate & continuity-vs-expansion admission (~2350 non-blank LOC)
  - canon: [HFS-SPEC, HFS-EBP, HFS-COMPAT]
  - capability: [ffi-abi-v2, platform-di-ports, authority-scopes]
  - deliverables: Route Wave-6 paged device roster validation (`N <= 1,024` nodes x multi-NVMe drives) through a complete versioned Wave-6 representability adapter (`src/edition/w6/`, bypassing legacy `kMaximumNodes=256` / `kMaximumPlacementEntries=1024` hardcoded checks; unit-tested with 257 nodes and 1,025 devices, `V21-GRILL-R3-C39`); strictly distinguish **net expansion** (`> 4` storage nodes OR wide consensus committees `C_CFT > 3/5`, requiring active signed storage admission AND separately versioned wide-committee qualification + entitlement capabilities, zero research-flag bypass!) from **continuity operations** (existing-membership writes, 1-for-1 failed-node/disk replacement, catastrophic recovery, evacuation, shrinking, read/scrub/repair/backup, and key access — ALWAYS authorized from previously committed membership even after entitlement expiry, `V21-GRILL-R3-C35/C40`).

- [ ] [PLT-016] Harvested Wave-6 CFT-First Daemon (`hfsd --git-gateway`), Unified Forge/Mesh CLI (`hfs.cli.v2.1`) & Opt-In BFT Factory Hook
  - layer: L6
  - harvest: true
  - depends_on: [PLT-014, PLT-015, PLT-018, PLT-008, PLT-009, PLT-012, ver#VER-010, ver#VER-011, ha#HA-012, ha#HA-013, sec#SEC-009, sec#SEC-010, git#GIT-014, mesh#MESH-013, mesh#MESH-014]
  - owned_paths: src/daemon/core/main.cc, src/daemon/core/hfs-module.cmake, src/daemon/w6/, src/cli/, tests/cpp/daemon/w6/, packaging/w6/, verify/gates/PLT-016.sh
  - oracle: verify/gates/PLT-016.sh
  - tier: T1
  - budget: loc<4650
  - est_loc: 3300
  - estimate_basis: CFT-first harvest composition wiring git & CFT mesh leaves + PLT-018 into hfsd (--git-gateway) and hfs CLI (exact frozen hfs.cli.v2 + additive hfs.cli.v2.1, stdio exemption) + opt-in non-DEFER HFS_ENABLE_BFT_AUTHORITY factory hook (~3300 changed LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-FROST, EXT-MDS]
  - capability: [hfsd-binary-composition, unified-operator-cli, certified-root-txn, authority-scopes]
  - deliverables: Compose Wave-6 Forge (`git#GIT-001..014`), CFT-first Decentralized Recovery (`mesh#MESH-001..008, 011..014`, zero optional BFT dependency!), `PLT-018`, and Wave-6 leaf adapters (`VER-009..011`, `HA-011..013`, `SEC-010`) into the **same two shipped binaries (`hfsd` + `hfs`, zero external DB/daemon fleet)**; expose opt-in `hfsd --git-gateway`, preserve exact frozen Community `hfs.cli.v2` verbatim when `0x0F` (`V21-GRILL-R3-C49`), add `hfs.cli.v2.1` (`path_b64`, decimal-string `u64`s, `elapsed_ms`), and exempt `hfs git serve --stdio` stdout from JSON; expose an explicit non-`DEFER` CMake option (`HFS_ENABLE_BFT_AUTHORITY=OFF` default) & link-time `register_bft_authority_factory()` hook so `PLT-017` composes optional BFT cleanly without modifying `main.cc` or using `cmake_language(DEFER)` (`V21-GRILL-R3-C06/R3-07`).

- [ ] [PLT-017] [Optional BFT Profile] Post-`M-060` Harvested BFT Authority Binary Composition (`hfsd` + `kByzantineAuthorityFeature`)
  - layer: L6
  - harvest: true
  - depends_on: [top#M-060, PLT-016, mesh#MESH-010]
  - owned_paths: src/daemon/w6_bft/, tests/cpp/daemon/w6_bft/, packaging/w6_bft/, verify/gates/PLT-017.sh
  - oracle: verify/gates/PLT-017.sh
  - tier: T1
  - budget: loc<2900
  - est_loc: 1850
  - estimate_basis: post-M-060 optional BFT harvest composition wiring MESH-009/010 into hfsd via PLT-016's non-DEFER HFS_ENABLE_BFT_AUTHORITY factory hook (strictly outside M-060 CFT closure) + live BFT binary smoke tests (~1850 non-blank LOC)
  - canon: [HFS-SPEC, EXT-BFT]
  - capability: [hfsd-binary-composition, authority-scopes]
  - deliverables: Strictly post-`M-060` (`top#M-060` prerequisite freezes CFT evidence first, `V21-GRILL-R3-C06`): wire optional `mesh#MESH-009` & `mesh#MESH-010` into `hfsd` via `PLT-016`'s non-`DEFER` `HFS_ENABLE_BFT_AUTHORITY` / `register_bft_authority_factory()` hook behind `kByzantineAuthorityFeature` (`1ULL << 8`, zero change to CFT-only `M-060` binaries when disabled!), verifying real BFT `CertifiedAuthorityPort` activation, `>= f+1` `EncodingCert` validation, and `QuorumCertV21` (`BFT_QC`) handling in live `hfsd` processes.

## Decisions

- DECIDE di_ports_and_harvest_binaries=8_cohesive_ports_in_PLT-011_plus_harvest_roots because composing `hfsd` inside leaf `ha` violates `leaf ↛ leaf` and `L2 < L3/L4` ordering, while 8 cohesive ports (`specs/wire_and_ports_v2.md` §5) break all 35+ cross-leaf links and the `ha <-> perf` cycle without port proliferation.
- DECIDE legacy_defer_ratchet=allowlist_9_paths_at_L0_zero_in_src_at_M040_zero_repo_at_M050 because 9 legacy files currently invoke `cmake_language(DEFER)` across L1/L2/L4/L5 (`tests/model`, `HFS-C-0039`, 6 `src/cli`, `tools/release/reproduce`); ratcheting avoids breaking intermediate builds while guaranteeing `0` `DEFER`s at release.
- DECIDE static_libfuse3182_rocksdb_blake3=single_ubuntu2404_deb_with_runtime_kernel_probes because statically linking pinned `libfuse 3.18.2`, `RocksDB`, and `libblake3` eliminates illegal `.deb` globs and `libfuse3 3.14` vs `3.18.2` conflicts while preserving clean Tier-A/B/C runtime probing across Linux `6.8`/`6.9+`/`6.14+`.
