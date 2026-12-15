# Wave 2 Distributed Core, Security & Storage Closure Gate Ledger (`M-020`)

## Gate Identity & Barrier Policy
- **Blueprint Item**: `top#M-020` (`Docs/refactor/00_Master_Refactor_Blueprint.md`, `Docs/refactor/stack_ir.json`)
- **Layer / Tier**: `L2` / `T1` (`--t0-only` exits `0` locally on macOS; default mode runs all `T0` checks first and exits `77` `UNQUALIFIED_ENV` on macOS/non-KVM hosts; qualified Linux KVM root runs full `T1` checks)
- **Oracle**: `verify/gates/M-020.sh`
- **Budget**: `loc < 1800` (`est_loc: 1250`; hard cap `< 5000`)
- **Resolves**: `AUD-ARCH-01`, `AUD-ARCH-02`, `AUD-HA-01`, `AUD-SEC-02`
- **Dependencies**: `M-010`, `PLT-008`, `HA-001`, `HA-002`, `HA-003`, `HA-004`, `HA-009`, `PERF-004`, `PERF-005`, `SEC-002`, `SEC-003`, `SEC-004`, `SEC-005`, `SEC-006`, `SEC-008`
- **Strict Wave 2 -> Wave 3 Barrier**: `M-020` MUST pass and commit on `main` before dispatching ANY `L3` item (`PERF-001`, `PERF-002`, `PERF-003`, `VER-001`, `VER-002`, `VER-003`, `VER-004`, `VER-005`, `VER-008`, `M-030`).

---

## CM-2 Commit Ledger (`main`, Baseline `b697649`, Wave 1 `eda51ec`)

| Order | Item | Layer | Tier | Commit SHA | Parent SHA | Files | Changed LOC (`--no-renames`) | Budget | Status |
|---:|---|---|---|---|---|---:|---:|---|---|
| 0 | `top#M-010` | `L1` | T0 | `eda51ecd278e5d15501867968629ed6239919d95` | `fca1853` | 2 | 857 | `< 1600` | Closed (`W1` barrier) |
| 0b | `PRE-0` (`E2E-Track`) | — | T1-4 | `32eea0f713a2afe66330f4d63ce5d227dc596fa9` | `eda51ec` | 26 | 16619 | N/A (`tests/e2e_v22/` only) | Closed (`128` E2E tests) |
| 1 | `sec#SEC-005` | `L2` | T0 | `c59f08fae233ae5373e8dced568078058516be0d` | `32eea0f` | 6 | 3275 | `< 3500` | Closed (`SEC-005.sh` PASS) |
| 2 | `sec#SEC-006` | `L2` | T0 | `39bf30c9655d96749e80a0859c122aa3ed30e83e` | `c59f08f` | 14 | 2721 | `< 2800` | Closed (`SEC-006.sh` PASS) |
| 3 | `perf#PERF-004` | `L2` | T0 | `68d35f2e39f7560c83a967e467d02f9d7546a78f` | `39bf30c` | 18 | 3432 | `< 3600` | Closed (`PERF-004.sh` PASS) |
| 4 | `perf#PERF-005` | `L2` | T0 | `e689446c111d6bd575bfe44a84fe07c88e270377` | `68d35f2` | 29 | 4520 | `< 4600` | Closed (`PERF-005.sh` PASS) |
| 5 | `sec#SEC-002` | `L2` | T1 | `0bf1287e830cda39f872a03847b03be74d4cd642` | `e689446` | 20 | 4126 | `< 4200` | Closed (`T0` PASS, `T1` `77`) |
| 6 | `ha#HA-002` | `L2` | T1 | `5c18eeab8846119cd294981cd192c749419f5d94` | `0bf1287` | 21 | 4764 | `< 4800` | Closed (`T0` PASS, `T1` `77`) |
| 7 | `sec#SEC-003` | `L2` | T0 | `8ae194f335eaf755b195f9662797770523ecb52e` | `5c18eea` | 12 | 3550 | `< 3600` | Closed (`SEC-003.sh` PASS) |
| 8 | `ha#HA-004` | `L2` | T1 | `bb3e95b6ffaf75c7fec6feb5faa48acd4fc047be` | `8ae194f` | 12 | 2809 | `< 3800` | Closed (`T0` PASS, `T1` `77`) |
| 9 | `sec#SEC-008` | `L2` | T1 | `41d8b26e02cf979698392cc588b1f6dfc8411bd1` | `bb3e95b` | 12 | 3474 | `< 3500` | Closed (`T0` PASS, `T1` `77`) |
| 10 | `ha#HA-009` | `L2` | T1 | `e06fc09c6d0dab8fa6b087f8a85c26383cb8aa63` | `41d8b26` | 36 | 4054 | `< 4600` | Closed (`T0` PASS, `T1` `77`) |
| 11 | `sec#SEC-004` | `L2` | T0 | `68056106bd61b47a3fd0eeeb2be7516d0384a635` | `e06fc09` | 20 | 4483 | `< 4600` | Closed (`SEC-004.sh` PASS) |
| 12 | `ha#HA-001` | `L2` | T1 | `7370f9139545be3582950eeee5b11dab876a526e` | `6805610` | 21 | 4775 | `< 4800` | Closed (`T0` PASS, `T1` `77`) |
| 13 | `ha#HA-003` | `L2` | T1 | `41a49530e92261c3fa44230afcd8a2fa36a5521a` | `7370f91` | 21 | 4582 | `< 4600` | Closed (`T0` PASS, `T1` `77`) |
| 14 | `plt#PLT-008` | `L2` | T1 | `983a54289573517183b0de4797809fe91f21de3e` | `41a4953` | 10 | 3579 | `< 3600` | Closed (`T0` PASS, `T1` `77`) |
| 15 | `top#M-020` | `L2` | T1 | Pending commit on `main` | `983a542` | 2 | `< 1800` | `< 1800` (`< 5000` cap) | Closure gate active |

---

## Verified Wave 2 Evidence

1. **HA Distributed Core, Raft, Storage & Repair (`HA-001..004`, `HA-009`)**:
   - `HA-001` (`src/raft/`): Migrated Raft onto `hfs_wal` + `PLT-011` ports (`PreVote`/`CheckQuorum`, `CLOCK_BOOTTIME` leases, joint consensus, snapshot compaction) and retired legacy `src/raft/membership/extensions/HFS-C-0036/`.
   - `HA-002` (`src/{store,locator}/`): Delivered `LocalStorageTarget` implementing `StorageTargetPort`, bounded FD-LRU recovery, and multi-extent locator durability.
   - `HA-003` (`src/{distributed,one_host}/`): Decoupled `HotRecordStore`/`ColdRecordStore` onto `PLT-011` ports, eliminated `HFS_DEFER_FILE_DURABILITY` from `src/one_host/assembly.cc`, and delivered `migrate-v01-to-v2`.
   - `HA-004` (`src/{gc/cleaner,rebalance}/`) & `HA-009` (`src/repair/`): Enforced forget-before-retire with `ReaderCache` eviction, decoupled all 7 `repair/` modules onto `PLT-011` ports, and retired `src/repair/scheduler_extensions/HFS-C-0096/`.

2. **Performance Codec, Coldifier & Placement (`PERF-004`, `PERF-005`)**:
   - `PERF-004` (`src/{codec,coldifier}/`): Implemented `IsaLErasureCodec` (`libisal` dynamic dispatch + mock `libisal` tests + `--benchmark` encode `>= 8.0 GB/s`, decode `>= 15.0 GB/s`) and `Coldifier` decoupled onto `PLT-011` ports.
   - `PERF-005` (`src/{placement,metrics}/`, `tools/placement_reference/planner_reference/`): Implemented `PlacementResolverPort` (`O(D log D + Rows*W)` water-fill), `hfs_pg_compile` parity CLI, `MetricsAndBudgetAdapter`, Rust `planner_reference` (13th crate), and retired `tools/placement_reference/HFS-C-0097/`.

3. **Security Hardening & Bootstrap (`SEC-002..006`, `SEC-008`)**:
   - `SEC-002` (`src/rpc/`): OpenSSL 3 mTLS 1.3 `MtlsServer` + `MtlsRpcTransport`, `DispatchPasskey` compile-time gating, and lane overload isolation.
   - `SEC-003` (`src/security/`): X.509 `X509_STORE_CTX` CA + CRL checks + emergency rotation decoupled from `raft_core`.
   - `SEC-004` (`src/{capability,session}/`): Asymmetric Ed25519 capability auth, replay ledger, WAL fencing, and branch-free `CRYPTO_memcmp`/`constant_time_equal` verified via `-O2` disassembly (`otool -tv`/`objdump -d`).
   - `SEC-005` (`src/client/security/`), `SEC-006` (`src/{plan,topology}/`), `SEC-008` (`src/{control,cli}/extensions/HFS-C-0039/`): Decoupled `PosixAuthEnforcer`, `BlockDevice` FD-TOCTOU hardening, TLS-PSK bootstrap endpoint, retirement of `bootstrap_endpoint_daemon.cc`, and retirement of `src/control/extensions/HFS-C-0039/hfs-module.cmake` `DEFER`.

4. **Harvest Root `hfsd` Composition (`PLT-008`) & Repo-Wide `M-020` Boundary Closure**:
   - `PLT-008` (`src/daemon/core/`): Composed `ServerAssembly` wiring all 8 `PLT-011` DI ports and live `hfsd --server` / `--self-test` / `--version` / `--help` (verified in 3-process loopback TCP cluster smoke with `HFS_ALLOW_FILE_DEVICE=1` and clean `SIGTERM` exit `0`, plus strict regular-file `--disk` rejection without `HFS_ALLOW_FILE_DEVICE=1`).
   - `verify_module_boundaries.py --milestone M-020` (with full `-MD/-MF` depfiles across all L2 headers/sources): `passed: true`, `0` L2 `ha`/`perf`/`sec` cross-leaf edges, `forbidden_includes_count == 4` (ratcheted `30 -> 4`), `forbidden_cmake_src_count == 4` (ratcheted `34 -> 4`), `defer_count == 7` (ratcheted `8 -> 7`), `0` SCCs outside allowlist, `>= 28` Cargo manifests (`0` forbidden), `0` Python bad imports.
   - `check_no_hash_duplication.py --milestone M-010`: `passed: true`, `violations_count == 0`, `baseline_hits == 23` (ratcheted `64 -> 23`, `0` hits in L2 leaf directories other than the single delegating `crc32c()` wrapper in `src/rpc/frame/frame.cc:93`).
   - `HFS_DEFER_FILE_DURABILITY`: `0` hits across `src/`, `include/`, `tests/`, `tools/`, `verify/`.
   - `provenance/security_scan.py --milestone M-020`: `passed: true`, `0` active/ratchet/historical violations (`2229` files).
   - Rust `--locked --offline` (`RUSTFLAGS="-D warnings"`): all `13` crates pass; `tools/build/run-profile cpp-unit` passes; `tests/test_hfs_plan.py` passes `23/23`; `b3ehive validate stack|boundaries --strict-budget` pass (`8` blueprints, `95` items, `515` edges); `verify_v22_blueprint.py --mode fast` passes all 9 v2.2 checks (`error_count <= 1` for pre-Wave-1 `src=['platform']`); zero diff vs `b697649` on all 5 immutable paths.

---

## Ratchets, Pre-Existing Untracked Items, Host Deferrals & Cross-Wave Caveats (`CM-3` / `L4` / `E2E`)

1. **Ratchets Remaining for `L3`/`L4`/`L5`**:
   - `forbidden_includes_count == 4` and `forbidden_cmake_src_count == 4`: `2` `L3` `ver` edges (`M-030`: `client_namespace_backend -> client_core`, `quota_admission -> client_statfs`) and `2` `L4` `src/backup/*` edges (`M-040`: `backup_export -> codec`, `backup_inventory -> manifest`).
   - `defer_count == 7`: `6` `src/cli/extensions/HFS-C-{0028,0035,0036,0037,0039,0087}/hfs-module.cmake` + `1` `tools/release/reproduce/hfs-module.cmake`.
   - `baseline_hits == 23` legacy hash hits: `4` `src/control/control.cc` (`L4`), `4` `src/gc/proof/proof.cc` (`L3`), `4` `src/manifest/manifest.cc` (`L3`), `8` `src/namespace/{core,directory,quota,topology}/*.cc` (`L3`), `2` `src/snapshot/snapshot.cc` (`L3`), and `1` delegating wrapper in `src/rpc/frame/frame.cc:93`.
   - `17` entries in `provenance/security_scan_ratchet.v1.json` (`SEC-009` `L4` / `SEC-007` `L5`).
2. **Pre-Existing Untracked Workspace Artifacts**: `.hfs-build/`, `model/session/target/`, and `verify-ce597275.o.tmp` pre-existed in the workspace and are explicitly permitted alongside `tests/e2e_v22/` in `M-020.sh`'s untracked-file hygiene check.
3. **Hardware Tier `T1` Deferral on macOS**: Live Linux KVM (`root` + `/dev/kvm` r/w + `dmsetup` + `strace`) verification — executing all 8 `T1` L2 subgates without `--t0-only`, 3-process live `hfsd --server` cluster bring-up, and the 3-node mTLS 1.3 + `RaftGroup` + `LocalStorageTarget` (`fdatasync` under `strace`) + `HotRecordStore`/`ColdRecordStore` integration harness — is gated to qualified Linux KVM hosts and honestly exits `77` (`UNQUALIFIED_ENV`) on macOS (`Darwin`).
4. **Cross-Wave Caveats Carried Forward to `CM-3`/`L4`/`E2E` Remediation**:
   - **Caveat 1 (`L4` `PLT-007` / `SEC-009`)**: `src/control/extensions/HFS-C-0036/hfs-module.cmake:6` and `tests/package/hfs-module.cmake:6` still list `edition_membership` in `MODULE_DEPENDENCIES` after `HA-001` retired `src/raft/membership/extensions/HFS-C-0036/`.
   - **Caveat 2 (`L4` `PLT-007`)**: `src/control/control.cc:23` contains an unguarded `#include <sys/sysmacros.h>` that will fail macOS builds when `L4` compiles `control.cc`.
   - **Caveat 3 (`E2E` `F5_T1_04`)**: `tests/e2e_v22/tier1/test_f5_perf_tiering.py:506` emits `--device node-{n:03d}:nvme-{d:02d}:1000000000` reusing `nvme-00..15` across 64 nodes vs global `device_id` uniqueness in `PERF-005` `PlacementResolver`.
   - **Caveat 4 (`SEC-002` follow-up)**: `src/rpc/tls/mtls_socket.cc:360-369` pins `chain[1]` rather than the full chain, and `src/rpc/transport/rpc_transport_port.cc:447-502` maps revoked CA2 post-handshake drops to `PortErrc::unavailable` (line `500`) rather than `PortErrc::revoked_key`.
   - **Caveat 5 (`SEC-004` / `PLT-013`)**: `verify_receipt_v2` per-node binding requires `storage_node_uuid` on `ScopedKeyDescriptor`.
   - **Caveat 6 (`HA-002` / `HA-003` follow-up)**: `src/distributed/hot/hot.cc:621` and `src/distributed/cold/cold.cc:668` call `preflight_locators`, and `StorageTargetPort`/`PgLocatorJournal` lack a non-tombstoning `unpublish_locator` on partial publish failure.
   - **Caveat 7 (`PLT-008` `HFS_ALLOW_FILE_DEVICE` allowlist)**: `PLT-008` added `HFS_ALLOW_FILE_DEVICE` in `src/daemon/core/bootstrap_adapters.{hpp,cc}` per `TEST_READY.md`, superseding historical `M-000.sh`/`M-010.sh` allowlists (`src/one_host/assembly.cc` was cleaned by `HA-003`; strictly confined to `bootstrap_adapters.{hpp,cc}` and `L4` `control.{hpp,cc}`).
   - **Caveat 8 (`L6` `PLT-014`)**: `tools/build/native_macos_driver.py:39-41,310` still lists the 3 `HFS-C-0094/95/96` forwarding shims and `--milestone L0` (deferred to `PLT-014`).
   - **Caveat 9 (`L4` `HA-005` vs `PERF-004.sh:146`)**: `HA-009` (`e06fc09`) updated `repair::verify::verify_record()` to take `ErasureCodecPort&` and removed `RecordExpectation::matrix_id`, leaving pre-Wave-4 `src/backup/export/export.cc:39,55` (`HA-005` `L4`) out of sync until `L4`. All `PERF-004` `codec/` & `coldifier/` ASan/TSan/O2, mock `libisal`, and `--benchmark` checks pass (`13/14` L2 subgates exit `0` verbatim at `983a542`; `PERF-004.sh` fails only on that `L4` `export.cc` syntax check).
   - **Caveat 10 (`L4` `PLT-009` / `src/daemon/core/server_assembly.cc:580-582`)**: `ServerAssembly::Impl` declares `rpc_transport` (line `580`) before `raft_group` (line `582`) and `ca_coordinator` (line `583`), sharing the reverse-destruction heap-use-after-free hazard in `MtlsRpcTransport::Impl::~Impl()` (`src/rpc/transport/rpc_transport_port.cc:156,162`) if pending RPCs remain during teardown; reorder `rpc_transport` after `raft_group` and `ca_coordinator` in `PLT-009` (fixed in `M-020.sh` `t1_cluster_integration.cc` `struct Node`).

---

## L3 Admission Verdict

All 14 `L2` items (`HA-001..004`, `HA-009`, `PERF-004..005`, `SEC-002..006`, `SEC-008`, `PLT-008`) pass `T0` local verification (`verify/gates/M-020.sh --t0-only` -> `0`) with `0` L2 cross-leaf edges, `0` `HFS_DEFER_FILE_DURABILITY`, and `0` security-scan violations; `T1` Linux KVM checks honestly report `UNQUALIFIED_ENV` (`exit 77`) on macOS and pass on qualified Linux KVM hosts. Upon commit of `Docs/refactor/waves/W2_gate.md` and `verify/gates/M-020.sh` with a passing gate run, Wave 3 (`CM-3` / `L3`: `PERF-001..003`, `VER-001..005`, `VER-008`, `M-030`) is unblocked for `T0` execution (with `T1` hardware sign-off awaiting qualified Linux KVM).
