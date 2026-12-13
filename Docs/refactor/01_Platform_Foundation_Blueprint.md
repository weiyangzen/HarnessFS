# HarnessFS v2 Platform Foundation Blueprint

```yaml
blueprint_id: plt
role: platform
same_name_gantt: 01_Platform_Foundation_Gantt.md
stable_id_pattern: "^PLT-\\d{3}$"
```

> Single-writer platform blueprint owning promoted shared contracts, cryptography, crash-safe WAL, schemas v2, unified C11 FFI ABI v2, real fault/trace harness, and L4 harvested operator CLI consolidation.
> Every item strictly obeys `0 < est_loc <= budget <= 5000` grounded in measured `HarnessFS v0.1.0` LOC.

## Goal

Eliminate cross-cutting duplication (12 CRC32C copies, 10+ SHA-256 copies, 9 FNV-1a copies, 4 broken WALs, 4 inconsistent FFI ABIs, bypassed dependency lock, 38.4 kLOC legacy scripts) and establish immutable shared contracts consumed by all four domain leaves (`ha`, `perf`, `sec`, `ver`).

## Checklist

- [ ] [PLT-000] Repo Hygiene, Root CMakeLists, Locked C++/Rust Dependencies & Legacy Execution-Harness Archival
  - layer: L0
  - scaffolding: true
  - owned_paths: CMakeLists.txt, tools/build/, tools/harnessfs_execution_authority.py, tools/harnessfs_execution_controller.py, tools/harnessfs_execution_tick.sh, tools/harnessfs_loc_auditor.py, benchmarks/analysis/src/.lib.rs.gdtp68cb, verify/gates/PLT-000.sh
  - oracle: verify/gates/PLT-000.sh
  - tier: T1
  - budget: loc<4500
  - est_loc: 2800
  - estimate_basis: tools/build/ (813 nloc) + root CMakeLists + pinned OpenSSL3/libfuse3/libisal2/libblake3/liburing lock + cleanup of 4 legacy harness scripts & stray dotfile (~2800 net edited/scaffolding LOC)
  - canon: [HFS-V01, HFS-SPEC, B3-V33]
  - capability: [locked-cpp-rust-build]
  - resolves: [AUD-BUILD-02, AUD-BUILD-03, AUD-ARCH-06]
  - deliverables: Add top-level `CMakeLists.txt`; pin `OpenSSL` (3.x), `libfuse3` (>=3.18.2), `libisal` (2.x), `libblake3`, and `liburing` in `tools/build/dependencies.v1.json` and enforce `LOCKED_DEPENDENCIES`; fix `HfsModule.cmake:219` `PUBLIC` transitive library propagation; remove `build_smoke` from production build and ban `cmake_language(DEFER)` target monkey-patching; add `community-production` and `v2-refactor` profiles to `tools/build/validation_registry.v1.json`; `git rm benchmarks/analysis/src/.lib.rs.gdtp68cb`; archive/remove 38.4 kLOC legacy `/home/sansha/` agent scripts from product tree.

- [ ] [PLT-001] Unified Hardware-Accelerated Cryptography & Checksum Platform (`hfs_crypto` + Rust `hfs-hash`)
  - layer: L1
  - depends_on: [PLT-000]
  - owned_paths: include/harnessfs/platform/crypto/, src/platform/crypto/, tests/cpp/platform/crypto/, verify/gates/PLT-001.sh
  - oracle: verify/gates/PLT-001.sh
  - tier: T1
  - budget: loc<4200
  - est_loc: 2900
  - estimate_basis: replaces 12 bit-by-bit crc32c + scalar blake3 (168 nloc in src/manifest/manifest.cc) + 10 SHA-256 copies + OpenSSL EVP Ed25519/HKDF/CSPRNG/RAII zeroized keys + vectors/bench (~2900 non-blank LOC)
  - canon: [EXT-BLAKE3, EXT-ED25519, EXT-ISAL, EXT-TLS13]
  - capability: [crypto-primitives]
  - resolves: [AUD-PERF-07, AUD-SEC-06, AUD-SEC-08, AUD-BUILD-03]
  - deliverables: Single `hfs_crypto` C++20 module providing SSE4.2/ARMv8 hardware CRC32C (`>= 10 GB/s` on 4 MiB), SIMD BLAKE3-256 (`>= 3 GB/s` via locked `libblake3`), OpenSSL 3 EVP SHA-256/HMAC-SHA-256/HKDF-SHA-256/Ed25519 sign & verify, CSPRNG (`RAND_bytes`), `CRYPTO_memcmp`, and `SecretBuffer` calling `OPENSSL_cleanse` on destruction; static lint forbidding new local `crc32c`/FNV-1a/SHA-256 copies.

- [ ] [PLT-002] Unified Crash-Safe WAL, Atomic Checkpoint & Dual-Slot Superblock Engine (`hfs_wal`)
  - layer: L1
  - depends_on: [PLT-000, PLT-001]
  - owned_paths: include/harnessfs/platform/wal/, src/platform/wal/, tests/cpp/platform/wal/, verify/gates/PLT-002.sh
  - oracle: verify/gates/PLT-002.sh
  - tier: T1
  - budget: loc<4500
  - est_loc: 3200
  - estimate_basis: consolidates WAL/checkpoint/superblock mechanics from raft/core (969 nloc), store/index (602 nloc), locator/journal (950 nloc), snapshot (964 nloc) into one verified engine (~3200 non-blank LOC)
  - canon: [EXT-POSIX, EXT-BLAKE3, HFS-SPEC]
  - capability: [durable-wal-engine]
  - resolves: [AUD-HA-02, AUD-HA-03, AUD-PERF-10]
  - deliverables: Single crash-safe WAL/checkpoint library with mandatory `flock`, unconditional parent-dir `fsync` on create/rename, `O_NOFOLLOW | O_CLOEXEC`, CSPRNG temp names (`O_EXCL`) + startup `.tmp-*` orphan sweep, deterministic torn-tail EOF header/payload truncation + `fsync` (while failing closed on mid-log corruption), `EINTR`-safe `pread`/`pwrite`, adaptive 50-200 us group-commit pipelining, hardware CRC32C+BLAKE3 framing, and A/B dual-slot fallback tolerating any single corrupt slot.

- [ ] [PLT-003] Frozen Format, Wire & Schema Contract v2 (Feature-Gated, Authenticated Receipts, Zero Magic Collisions)
  - layer: L1
  - depends_on: [PLT-001]
  - owned_paths: include/harnessfs/format/, schemas/, compatibility/, tests/cpp/format/, verify/gates/PLT-003.sh
  - oracle: verify/gates/PLT-003.sh
  - tier: T1
  - budget: loc<4200
  - est_loc: 2800
  - estimate_basis: include/harnessfs/format (974 nloc) + schemas (581 nloc) + compatibility (248 nloc) + v2 extensions & golden vectors (~2800 non-blank LOC)
  - canon: [HFS-COMPAT, HFS-SPEC, EXT-BLAKE3, EXT-ED25519]
  - capability: [format-schema-v2]
  - resolves: [AUD-ARCH-05, AUD-HA-06, AUD-HA-09, AUD-VER-02, AUD-VER-04]
  - deliverables: Preserve v1.0/v1.1 decoders; add `required_format_features` bitmask to `PersistentHeader` v2 (`kFileVersionControlFeature = 1ULL << 1U`, `kJointConsensusFeature = 1ULL << 2U`); reserve distinct 4-byte magics (`HFVR` VersionRecord, `HFSJ` Snapshot/Version journal, retire colliding `'HFSM'`/`'HFSP'` reuse); extend `HFSC` Raft commands (`commit_version..snapshot_delete`, `joint_config`); define `HFMB` v2 (`child.generation <= block.generation` & cross-inode `BlockRef`); define BLAKE3 `'HFSGCP'` v2 with `file_versions` fence; add Ed25519 storage-node signature field to `DurableReceipt`; optimize `format::Writer` to single pre-reserved allocation and `PlacementMap` validator to `O(E log E)`.

- [ ] [PLT-004] Unified C11 Extension ABI v2 & Signed Dynamic Loader (`edition` + `control`/`io`/`repair` Hooks)
  - layer: L1
  - depends_on: [PLT-001, PLT-003]
  - owned_paths: include/harnessfs/edition/, include/harnessfs/extensions/, src/edition/, src/extensions/, tests/cpp/edition/, tests/cpp/extensions/, verify/gates/PLT-004.sh
  - oracle: verify/gates/PLT-004.sh
  - tier: T1
  - budget: loc<4500
  - est_loc: 3400
  - estimate_basis: src/edition (558 nloc) + src/extensions (2028 nloc) + unified C11 ABI v2 headers, Ed25519 .so signature verifier & sanitizer/fuzz tests (~3400 non-blank LOC)
  - canon: [HFS-SPEC, HFS-EBP, EXT-ED25519]
  - capability: [ffi-abi-v2]
  - resolves: [AUD-ARCH-07, AUD-SEC-12, AUD-AGENT-02]
  - deliverables: Consolidate `HFS-C-0094/95/96` into domain paths (`src/extensions/{control,io,repair}/`); fix `decision.cc` dropped `topology_epoch` marshalling; enforce exact `struct_size ==` & `static_assert` layout checks across all 4 ABIs; eliminate UB `try/catch(...)` across `extern "C"` (return typed error codes only); replace self-defeating Community-bit-equality check in control SPI with safety-invariant verifier + watchdog deadline isolation; add Ed25519 code-signature verification on dynamic extension loading; remove hardcoded `2..4` checks outside `edition::admission`.

- [ ] [PLT-005] Real Multi-Process Cluster, `dm-flakey`/Power-Cut Tear, NetNS Partition & Live Model Trace Harness
  - layer: L1
  - depends_on: [PLT-000, PLT-001, PLT-002, PLT-003]
  - owned_paths: tests/harness/, model/, tests/linearizability/, verify/gates/PLT-005.sh
  - oracle: verify/gates/PLT-005.sh
  - tier: T1
  - budget: loc<4800
  - est_loc: 3500
  - estimate_basis: new multi-process cluster/dm-flakey/netns runner (~1800 nloc) + model/ live trace conformance adapter & versioning model ops (~1700 nloc, extending existing 7601 nloc Rust crates)
  - canon: [HFS-SPEC, EXT-RAFT, B3-V33]
  - capability: [cluster-test-harness]
  - resolves: [AUD-VERIF-01, AUD-VERIF-03]
  - deliverables: Reusable multi-process `hfsd` cluster spawner with TCP/netns partition controller (`tc`/`iptables`), random `SIGKILL` & sector-level `dm-flakey`/tear injector, structured client history recorder piped directly into `tests/linearizability/`, and live C++ trace-conformance adapter replaying real `hfsd` metadata/publication/version traces against `model/{core,namespace,publication,session,replay}` (keeping all 72 existing Rust tests green).

- [ ] [PLT-006] Unified Cluster Core Types, Authenticated `FileHandle`, PosixAuth Interface & Live Telemetry Contract
  - layer: L1
  - depends_on: [PLT-001, PLT-002, PLT-003]
  - owned_paths: include/harnessfs/platform/cluster/, src/platform/cluster/, tests/cpp/platform/cluster/, verify/gates/PLT-006.sh
  - oracle: verify/gates/PLT-006.sh
  - tier: T1
  - budget: loc<3500
  - est_loc: 2200
  - estimate_basis: unified FileHandle + HMAC tag, ClusterStatus without hardcoded policy defaults, PosixAuthEnforcer & ShadowTreeHandler narrow interfaces (~2200 non-blank LOC)
  - canon: [HFS-SPEC, EXT-POSIX, EXT-ED25519]
  - capability: [cluster-core-types]
  - resolves: [AUD-ARCH-04, AUD-ARCH-05, AUD-SEC-09]
  - deliverables: Define canonical `FileHandle{cluster_id, ino, generation, hmac_sha256}` keyed by CSPRNG cluster secret (replacing split `InodeHandle` vs `FileHandle`); define narrow C++ interfaces (`PosixAuthEnforcer`, `VersionShadowHook`, `ClusterControlClient`) enabling zero-overlap composition between `perf`, `sec`, `ha`, and `ver` leaves; remove hardcoded `policy="raid6"`, `cold="2+2"`, `hot="REP3"` struct defaults.

- [ ] [PLT-007] Harvested Unified Operator CLI, Control-Plane Consolidation & Documentation Truthfulness
  - layer: L4
  - harvest: true
  - depends_on: [PLT-006, ha#HA-003, ha#HA-004, ha#HA-005, ha#HA-006, ha#HA-007, perf#PERF-001, perf#PERF-005, sec#SEC-002, sec#SEC-006, ver#VER-006]
  - owned_paths: src/cli/, src/control/, include/harnessfs/control/, tests/cpp/cli/, README.md, Docs/quickstart/, verify/gates/PLT-007.sh
  - oracle: verify/gates/PLT-007.sh
  - tier: T1
  - budget: loc<4900
  - est_loc: 4200
  - estimate_basis: src/cli (1199 nloc) + src/control core/status/extensions excluding HFS-C-0035/39 (1850 nloc) + new hfs version/snapshot/explain/disk/policy commands & README fix (~4200 non-blank LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, EXT-POSIX]
  - capability: [unified-operator-cli]
  - resolves: [AUD-ARCH-04, AUD-ARCH-06, AUD-SEC-10, AUD-VER-06, AUD-AGENT-01]
  - deliverables: Consolidate all `HFS-C-00XX` CLI/control folders into `src/cli/` & `src/control/`; eliminate `HFS_HFSD` arbitrary exec & `execlp("fusermount3")` PATH hijack (use fixed trusted absolute paths + `execve`); wire EVERY advertised command (`init` in `PENDING` until 2-node quorum, `join` fail-closed `--plan`, `mount`/`unmount`, live `status` via `metrics::render_status`, `explain`, `disk add/replace`, `policy get/set`, real `scrub`/`fsck`, real `backup`/`restore`/`force-new-cluster`, real `upgrade`, `version *`, `snapshot *`) over mTLS RPC; verify every `README.md` and `Docs/quickstart/community.md` command verbatim in CI.

## Decisions

- DECIDE platform_harvest_cli=PLT-007_harvest_true because `hfs` CLI and `src/control/` orchestrate all four domain leaves (`ha`, `perf`, `sec`, `ver`); placing consolidation in a `harvest: true` platform item prevents sibling leaf-to-leaf edges and enforces a single authoritative CLI binary.
- DECIDE crypto_backing=openssl3_evp_plus_libblake3_plus_hw_crc32c because audited libraries eliminate hand-rolled crypto bugs and 12x CRC32C duplication while achieving `>=10 GB/s` CRC32C and `>=3 GB/s` BLAKE3; else keep portable verified fallback behind the same `hfs_crypto` ABI for non-SIMD CPUs only.
