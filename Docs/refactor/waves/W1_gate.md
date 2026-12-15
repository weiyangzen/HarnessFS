# Wave 1 Platform Foundation Closure Gate Ledger (`M-010`)

## Gate Identity & Barrier Policy
- **Blueprint Item**: `top#M-010` (`Docs/refactor/00_Master_Refactor_Blueprint.md`, `Docs/refactor/stack_ir.json`)
- **Layer / Tier**: `L1` / `T0` (strict local hard-fail; `exit 77` is forbidden on `T0`)
- **Oracle**: `verify/gates/M-010.sh`
- **Budget**: `loc < 1600` (`est_loc: 1100`; hard cap `< 5000`)
- **Resolves**: `AUD-ARCH-05`, `AUD-ARCH-07`, `AUD-BUILD-02`
- **Dependencies**: `top#M-000`, `plt#PLT-001`, `plt#PLT-002`, `plt#PLT-003`, `plt#PLT-004`, `plt#PLT-005`, `plt#PLT-006`, `plt#PLT-011`
- **Strict Wave 1 -> Wave 2 Barrier**: `M-010` MUST pass and commit on `main` before dispatching ANY `L2` item (`ha#HA-001`, `ha#HA-002`, `ha#HA-003`, `ha#HA-004`, `ha#HA-009`, `perf#PERF-004`, `perf#PERF-005`, `sec#SEC-002`, `sec#SEC-003`, `sec#SEC-004`, `sec#SEC-005`, `sec#SEC-006`, `sec#SEC-008`, `plt#PLT-008`, `top#M-020`).

---

## CM-1 Commit Ledger (`main`, Baseline `b697649`)

| Order | Item | Layer | Commit SHA | Parent SHA | Files | Ins (+) | Del (-) | Changed LOC (`--no-renames`) | Budget | Status |
|---:|---|---|---|---|---:|---:|---:|---:|---|---|
| 0 | Baseline | — | `b697649884a2465b51af15eb5d88e3d8f331c47e` | `5d7e5bf` | — | — | — | — | — | `refactor/v2-b3ehive-blueprint` |
| 1 | `plt#PLT-000` | `L0` | `b77e652f879656d6b5a0b46bb07d191aa91e90fc` | `b697649` | 16 | 2390 | 741 | 3131 | `< 3200` | Closed (`CM-1` `L0`) |
| 2 | `plt#PLT-010` | `L0` | `b88e702fa634a99a0b8c2c9fc3d87b96f64418c7` | `b77e652` | 5 | 446 | 7 | 453 | `< 1200` | Closed (`CM-1` `L0`) |
| 3 | `perf#PERF-000` | `L0` | `525bbca495bd7de406b6f76c7850bb352cdbc267` | `b88e702` | 6 | 1702 | 611 | 2313 | `< 2500` | Closed (`CM-1` `L0`) |
| 4 | `sec#SEC-001` | `L0` | `a0d5cf1c2aaf64a21e171b786b49af93401482c5` | `525bbca` | 52 | 1690 | 675 | 2365 | `< 2400` | Closed (`CM-1` `L0`) |
| 5 | `top#M-000` | `L0` | `02503eb66531cac207174f4d0ca2b4869b41baeb` | `a0d5cf1` | 2 | 571 | 0 | 571 | `< 1200` | Closed (`W0` barrier) |
| 6 | `plt#PLT-001` | `L1` | `43996bcde2ef41ae6254be175a3943976bfdd2cd` | `02503eb` | 22 | 4097 | 0 | 4097 | `< 4200` | Closed (`PLT-001.sh` PASS) |
| 7 | `plt#PLT-003` | `L1` | `e8ac3550840362d3aa6c9018d17146c0d32bfa7b` | `43996bc` | 21 | 4003 | 60 | 4063 | `< 4400` | Closed (`PLT-003.sh` PASS) |
| 8 | `plt#PLT-002` | `L1` | `df7c4db8aa0df336a5c8b9ee6b9cf8846e333a62` | `e8ac355` | 14 | 4495 | 0 | 4495 | `< 4500` | Closed (`PLT-002.sh` PASS) |
| 9 | `plt#PLT-006` | `L1` | `1d59bc119f628ff044d155585e3a126413f009d3` | `df7c4db` | 16 | 3448 | 0 | 3448 | `< 3500` | Closed (`PLT-006.sh` PASS) |
| 10 | `plt#PLT-005` | `L1` | `79b3a353bce8ed95cd90c17e60a79f54b218c3f4` | `1d59bc1` | 40 | 4608 | 58 | 4666 | `< 4800` | Closed (`PLT-005.sh` PASS) |
| 11 | `plt#PLT-011` | `L1` | `e0a179cf4c15c1728536431e91383e579986b8e2` | `79b3a35` | 25 | 4146 | 2 | 4148 | `< 4200` | Closed (`PLT-011.sh` PASS) |
| 12 | `plt#PLT-004` | `L1` | `fca1853c666252e1570647403b81392aa37b0b54` | `e0a179c` | 43 | 3022 | 1670 | 4692 (`4626` rename-detected) | `< 4850` | Closed (`PLT-004.sh` PASS) |
| 13 | `top#M-010` | `L1` | Pending commit on `main` | `fca1853` | 2 | — | — | `< 1600` (`< 5000` cap) | `< 1600` | Closure gate active |

---

## Verified Wave 1 Evidence

1. **Canonical Crypto & Hash Parity (`plt#PLT-001`)**:
   - `hfs_crypto` (`include/harnessfs/platform/crypto/`, `src/platform/crypto/`) delivers hardware-accelerated ARMv8 CRC32C with portable fallback, BLAKE3-256 (NEON/portable macOS fallback), OpenSSL 3 EVP SHA-256 / HMAC / HKDF / Ed25519, `RAND_bytes`, `CRYPTO_memcmp`, and `SecretBuffer` with zero `openssl/` or `blake3.h` leaks into public headers.
   - Verified via ASan+UBSan and `-O2` `crypto_vectors_test` (`--bench`), cross-target `-Werror` builds, Rust `hfs-hash` (`src/platform/crypto/hfs-hash/`, `3` tests `--locked --offline`), and live C++ <-> Rust `--parity-stdin` & `--raw-file` differential checks.

2. **Durable Crash-Safe WAL Engine (`plt#PLT-002`)**:
   - `hfs_wal` (`include/harnessfs/platform/wal/`, `src/platform/wal/`) enforces `flock`, directory `fsync`, `O_NOFOLLOW | O_CLOEXEC`, CSPRNG `.tmp-*` orphan sweep, torn-tail EOF truncation, `EINTR`-safe I/O, group-commit pipelining, CRC32C+BLAKE3 framing, A/B dual-slot superblock, and `#if defined(__linux__)` `fdatasync` + `#if defined(__APPLE__)` `F_FULLFSYNC` in `posix_io.cc`.
   - Verified under ASan+UBSan and `-O2` via `wal_engine_test`.

3. **Frozen Wire/Persistence Formats & Schemas v2 (`plt#PLT-003`)**:
   - Uniform little-endian v2 formats + read-only v1.0/v1.1 decoders (`include/harnessfs/format/`) for `HFSP` (`124 B`), `HFSR` (`224 B`), `HFVR` (`236 B`), `HFVH`, `HFGP` (`192 B`), `QuorumCertV21`, `HFMB` v2 height acyclicity, and sparse `HFSC` opcodes (`10..27`), plus `0x0F` feature-mask registry (`0x01C0` retired, `0x0E3F` Wave-6).
   - Validated via ASan+UBSan and `-O2` `format_contract_test` + `format_v2_contract_test`, `>= 16` JSON Schemas in `schemas/`, `>= 2` upgrade manifests in `compatibility/`, and complete removal of legacy CRC32C duplication from `include/harnessfs/format/codec.hpp` (`0` `M-010` hash-lint hits in `include/harnessfs/format/`).

4. **Cluster Core Types & Auth/Shadow Hooks (`plt#PLT-006`)**:
   - `include/harnessfs/platform/cluster/` & `src/platform/cluster/` implement `EncodedHandle` (`72 B` LE + HKDF domain subkeys + dual-active `key_epoch`), `CapacitySnapshot`, `PosixAuthEnforcer`, `VersionShadowHook`, and `ClusterControlClient`, with zero hardcoded layout/policy defaults (`raid6`/`2+2`/`REP3`) and strict header isolation.
   - Verified under ASan+UBSan and `-O2` via `cluster_core_test`.

5. **32-Module DI Ports & Daemon Bounded Queues (`plt#PLT-011`)**:
   - `include/harnessfs/platform/ports/` defines the `8` cohesive pure-virtual DI ports (`RpcTransportPort`, `RaftLogPort`/`CertifiedAuthorityPort`, `MetadataStateMachinePort`/`ManifestReader`, `StorageTargetPort`, `CapabilityAuthPort` 5-way key-role registry, `ErasureCodecPort`, `PlacementResolverPort`, `MetricsAndBudgetPort`) with zero leaf or `platform/wal/` includes.
   - `src/daemon/queues/` provides `BoundedBudget`, `BoundedQueueBudget`, slab `BufferPool`, `MemoryBudget`, and `BackgroundSchedulerBudget`, verified under ASan+UBSan, **TSan**, and `-O2` via `ports_and_queues_test`, plus `src/rpc/transport/transport.cc` compatibility compilation.

6. **C11 ABI v2 Extensions & Zero `plt->leaf` Decoupling (`plt#PLT-004`)**:
   - Consolidated `HFS-C-0094/95/96` into `src/extensions/{control,io,repair}/`, decoupled `extension_control_spi` and `repair` headers onto `PlacementResolverPort` (eliminating all `plt->leaf` `#include` and CMake dependencies), enforced Community `2..4`-node plain 1D RAID-5 defaults and `decision.cc` `topology_epoch`, added C11 ABI v2 `hfs_retention_policy_v2` and Ed25519 `.so` verification (`signed_loader`), with zero `catch(...)` and exact `struct_size ==`.
   - Verified via C11 `-pedantic-errors` syntax & 5 `abi_c11_contract.c` runs, shared `.so` load test, 6 C++ suites (ASan+UBSan & `-O2`), and TSan on `control_extension_contract_test` and `retention_v2_test`.

7. **Cluster Harness, Linearizability & Model Trace Conformance (`plt#PLT-005`)**:
   - `tests/harness/` provides multi-process supervision, fault plans, linearizability history recording, and `cluster_harness_runner` (exiting `2` on invalid `--mode` and honestly exiting `77` on non-Linux across `probe`/`live-cluster`/`dm-flakey`/`netns`).
   - `model/` + `tests/linearizability/` + C++ conformance suites pass live `model_trace_emitter` -> `hfs_model_trace_replay` (all 7 event/rejection counters `> 0`) + `harnessfs-failover-linearizability --ndjson` + `failover_history_matrix` (`8` histories, `32` mutations) + negative tamper rejections, and retire the `tests/model/namespace/conformance/hfs-module.cmake` `DEFER` (`9 -> 8`).

8. **Repo-Wide Wave 1 Integration, Rust, Python, Profiles & Oracles**:
   - `verify_module_boundaries.py --milestone M-010` passes across `/usr/bin/python3` (`3.9.6`) and `/opt/homebrew/bin/python3` (`3.15.2`) with real `-MD/-MF` depfiles: `0` `plt->leaf` edges, `0` new forbidden/CMake/DEFER edges, `0` SCCs outside allowlist, `>= 28` Cargo manifests (`0` forbidden), `0` Python bad imports.
   - All `12` CM-1 Rust crates pass `--locked --offline` with `RUSTFLAGS="-D warnings"` (`103` passed tests total; `66` across the `6` `PLT-005` crates).
   - `tests/test_hfs_plan.py` passes `23/23`; all `6` `tools/build/run-profile` profiles (`cpp-build`, `cpp-unit`, `rust-build`, `rust-unit`, `community-production`, `v2-refactor`) pass; `check_no_hash_duplication.py --milestone M-010` passes (`0` violations); `provenance/security_scan.py` passes (`0` active/ratchet/historical violations); `b3ehive validate stack|boundaries --strict-budget` pass (`8` blueprints, `95` items, `515` edges); zero diff vs `b697649` across all `5` immutable artifacts.

---

## Ratchets, Follow-Up Notes & Host Deferrals Carried Forward

1. **Boundary, `DEFER` & Hash-Duplication Ratchets (`tools/build/boundary_ratchet.v1.json`)**:
   - `forbidden_includes`: ratcheted down `32 -> 30` (`26` retiring at `M-020`, `2` at `M-030`, `2` at `M-040`; `0` `plt->leaf` remaining).
   - `forbidden_cmake_src_deps`: ratcheted down `35 -> 34` (`30` retiring at `M-020`, `2` at `M-030`, `2` at `M-040`; `0` `plt->leaf` remaining).
   - `defer_allowlist`: ratcheted down `9 -> 8` (`6` `src/cli/extensions/HFS-C-*`, `1` `src/control/extensions/HFS-C-0039`, `1` `tools/release/reproduce`; `<= 1` & `0` in `src/` at `M-040`, `0` repo-wide at `M-050`).
   - `check_no_hash_duplication.py --milestone M-010`: `64` remaining L2–L4 legacy hits across `20` `src/` files (`0` hits in `include/harnessfs/format/`, `0` violations).

2. **`HA-003` (`L2` / `M-020`) Legacy Durability-Bypass & File-Device Ratchets**:
   - `HFS_DEFER_FILE_DURABILITY` remains strictly confined to the single legacy line `src/one_host/assembly.cc:457` (`0` in `include/`, `verify/`, `tests/harness/`), `unset` during all gate executions.
   - `HFS_ALLOW_FILE_DEVICE` in `src/` and `include/` remains strictly confined to `src/one_host/assembly.cc`, `src/control/control.cc`, and `include/harnessfs/control/control.hpp` (`L2` `ha#HA-003`, `L4` `plt#PLT-007`/`plt#PLT-012`, `L5` `ha#HA-008`).

3. **`HA-009` (`L2` / `M-020`) Legacy Repair Scheduler Extension**:
   - `src/repair/scheduler_extensions/HFS-C-0096/` (`dispatcher.cc`, `hfs-module.cmake`) remains owned by `ha#HA-009` (`Docs/refactor/02_HA_Distributed_Storage_Blueprint.md`) for retirement in `L2`.

4. **`PLT-014` (`L6` / `M-060`) Forwarding Shims & Build Driver Milestone**:
   - `tools/build/native_macos_driver.py:39-41` references the `3` 1-line `#include` forwarding shims retained by `PLT-004` (`src/extensions/control/HFS-C-0094/dispatcher.cc`, `src/extensions/io/HFS-C-0095/dispatcher.cc`, `src/extensions/repair/HFS-C-0096/extension.cc`), and line `310` invokes `verify_module_boundaries.py --milestone L0`. Because `tools/build/native_macos_driver.py` and `src/extensions/` lie outside `plt#PLT-014`'s `stack_ir.json` `owned_paths`, `L6` dispatch must explicitly coordinate ownership when updating `PORTABLE_CPP_SOURCES`, retiring those `3` shims, and advancing the driver's boundary milestone.

5. **`SEC-009` (`L4`) & `SEC-007` (`L5`) Security Scan Ratchet (`provenance/security_scan_ratchet.v1.json`)**:
   - `17` ratcheted entries (`6` historical docs/blueprints, `4` permanent negative SBOM fixtures + `verify/gates/PLT-010.sh`, `4` `L4` `sec#SEC-009` packaging/SBOM files, `3` `L5` `sec#SEC-007` release crates) remain enforced under `monotonic_multiset_sha256`.

6. **`00_Master_Refactor_Blueprint.md` Keep/Rebuild Coverage & `T1` Linux CI Deferrals**:
   - Immutable `Docs/refactor/verify/verify_refactor_blueprint.py` checks `src/*` against `00_Master_Refactor_Blueprint.md`'s pre-Wave-1 keep/rebuild table, which omits the new Wave-1 `src/platform/` directory; `verify_v22_blueprint.py --mode fast` therefore emits that single expected `campaign1_non_regression` coverage note (`error_count == 1`) while all `9` v2.2 checks pass.
   - Live `cmake`/`ctest` execution (when `cmake` is absent on the `T0` macOS host) and live Linux `/dev/kvm`, `/dev/fuse`, `dm-flakey`, and `netns` cluster execution (`cluster_harness_runner` `exit 77` on macOS) are deferred to `T1` Linux CI.

---

## L2 Admission Verdict

Wave 1 (`PLT-001`, `PLT-002`, `PLT-003`, `PLT-004`, `PLT-005`, `PLT-006`, `PLT-011`, `M-010`) satisfies all `CM-1` platform foundation, crypto/WAL/wire/ABI/port/harness, boundary, hash-lint, security, and oracle criteria. Upon commit of `Docs/refactor/waves/W1_gate.md` and `verify/gates/M-010.sh` with a passing run of `verify/gates/M-010.sh`, Wave 2 (`CM-2` / `L2`: `HA-001..004`, `HA-009`, `PERF-004..005`, `SEC-002..006`, `SEC-008`, `PLT-008`, `M-020`) is unblocked.
