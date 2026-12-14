# HarnessFS v2 / v2.1 Verification Boundary Checker, Anti-Gaming Oracles, Agent CLI & Enterprise Handoff Specification

> Governs `PLT-000`, `PLT-005`, `PLT-012`, `PLT-014`, `PLT-015`, `PLT-016`, `VER-006`, `VER-007`, `GIT-014`, `GIT-015`, `MESH-015`, `M-010`, `M-020`, `M-050`, `M-055`, `M-060`.

---

## 1. Dynamic Ownership-Aware Module CMake + `#include` Boundary-Checker Algorithm (`PLT-000`, `PLT-014`, `M-010`, `M-020`, `M-060`)

Implemented in `tools/build/verify_module_boundaries.py` and invoked in `M-010`/`M-020` (`T0`) and extended dynamically in `PLT-014` (`L6`) — **never hardcoding 32 modules forever** and explicitly configuring `boundaries.code_extensions: [".c", ".cc", ".cpp", ".h", ".hpp", ".rs", ".py", ".cmake"]` in `Docs/refactor/blueprint_stack.json`:

1. **Dynamic Ownership Map**: Parse `Docs/refactor/stack_ir.json` to map every `src/*` and `include/harnessfs/*` directory (all 32 baseline modules + Wave-6 `src/git/*`, `src/mesh/*`, and `src/*/w6/` directories) to its blueprint role (`plt`, `ha`, `perf`, `sec`, `ver`, `git`, `mesh`) and `harvest: true` status (`PLT-007`, `PLT-008`, `PLT-009`, `PLT-012`, `PLT-016` ONLY). Reject any unowned header or implementation file.
2. **CMake Graph Extraction**: Parse every `hfs-module.cmake` (`MODULE_DEPENDENCIES`, `target_link_libraries`, `hfs_add_executable`) AND generated `compile_commands.json` dependency files (`-MD`/`-MF`) to build directed edge set `E_cmake` (detecting indirect transitive library leakage too!).
3. **Header Include Extraction**: Scan every `.c`, `.cc`, `.cpp`, `.h`, `.hpp` file for `#include "harnessfs/..."` / `<harnessfs/...>` to build `E_inc`.
4. **Hard Fail Conditions (exit non-zero)**:
   - Any edge `(u -> v)` in `E_cmake U E_inc` where `owner(u) ∈ {ha, perf, sec, ver, git, mesh}`, `owner(v) ∈ {ha, perf, sec, ver, git, mesh}`, and `owner(u) != owner(v)` (**0 `leaf -> leaf` edges**).
   - Any edge `(u -> v)` where `owner(u) == plt` (and `u` is NOT in an approved `harvest: true` root) and `owner(v) ∈ {ha, perf, sec, ver, git, mesh}` (**0 non-harvest `plt -> leaf` edges**).
   - Any edge from `include/harnessfs/platform/ports/` to any header outside `stdlib`, `format/`, `platform/crypto/`, `platform/cluster/`.
   - Any SCC of size `>= 2` in `E_cmake U E_inc` (Tarjan's algorithm — **0 cycles**).
   - Any `cmake_language(DEFER)` outside the frozen 9-path L0 allowlist (`<= 1` at `M-040`, `0` repo-wide at `M-050` and `M-060`).

---

## 2. Anti-Gaming Oracle Contract (`PLT-005`, `PLT-015`, `HA-008`, `PERF-007`, `GIT-015`, `MESH-015`, `M-050`, `M-060`)

Every `T1`/`T2`/`T2+` verification gate MUST enforce all 6 anti-gaming rules:

1. **Zero Exit-0 Skips (`exit 77`)**: Missing Linux KVM, `/dev/fuse`, `dm-flakey`, frozen 4-node 25GbE lab (`T2`), or qualified 8..64+ node scale lab (`T2+`) MUST exit **`77` (`UNQUALIFIED_ENV`)**, NEVER `0`. `M-050` rejects any exit-`77` across `T0+T1+T2`; `M-060` rejects any exit-`77` across declared `T0+T1+T2+T2+` qualification gates. A 1,024-node simulation proves algorithmic scaling & fault injection only — it NEVER substitutes for physical `T2+` production readiness!
2. **Real Live Multi-Process Evidence**: Every `T1` cluster test asserts `>= 3` live `hfsd` PIDs (`pgrep -x hfsd`), `ESTAB` TCP sockets (`ss -tnp`), and non-zero TLS 1.3 handshake counters in `metrics::Registry` (`0` in-memory mock transport allowed).
3. **Zero Substitution Check**: `mount` / `lsblk` / `/proc/mounts` capture MUST assert zero `nfs`, `nfs4`, `mdadm`, or `losetup` devices backing the test mount.
4. **Live Model Trace Conformance + 13 Wave-6 Formal Invariants (`PLT-005`, `PLT-015`)**: C++ `hfsd` emits deterministic NDJSON operation traces replayed through Rust `model/{core,namespace,publication,session,replay}` and `model/w6/` verifying 0 divergences across `CanonicalSingleHistory`, `AtomicRefSetPublication`, `NoDanglingCommittedObject`, `NoUnauthorizedScopeTransition`, `NoUnsealedDurabilityClaim`, `NoCrossEpochReplay`, `NoRecoveryToCanonicalEscalation`, `NoReachableObjectDeletion`, `NoTombstoneResurrection`, `NoApprovalReuseAcrossRevision`, `NoDuplicateRecoverySigner`, `NoNonceReuse`, and `PreserveAllImportedRecoveryHeads` (exhaustively model-checked on `N=4, K=2` dual-island state space before scaling!).
5. **No Silent Durability Bypass**: Binary grep + `strace` asserts `0` occurrences of `HFS_DEFER_FILE_DURABILITY`, `HFS_ALLOW_FILE_DEVICE`, `::system(`, `popen(`, and `fdatasync >= 1` per durable commit boundary.
6. **Honest Benchmark Separation (`GIT-015`, `MESH-015`)**: Monorepo benchmarks MUST separate cold vs warm caches, native FUSE vs Git protocol serialization, O(1) descriptor creation vs `Ω(N)` full enumeration, logical vs physical bytes, metadata RAM vs total disk, and `COMMITTED` vs `SOVEREIGN_SEALED` latency.

---

## 3. Normative Agent-Harness & Monorepo CLI / FUSE Contract (`PLT-012`, `PLT-016`, `VER-006/007`, `GIT-014`)

### 3.1 Canonical `hfs --json` Schema (`hfs.cli.v2`)
Every subcommand (`status`, `explain`, `disk`, `policy`, `version *`, `snapshot *`, `workspace *`, `repo *`, `mr *`, `recovery *`, `git serve --stdio`, `backup`, `restore`, `recover-quorum`, `upgrade`, `security *`, `migrate-v01-to-v2`) supports `--json` returning:
```json
{
  "schema": "hfs.cli.v2",
  "command": "repo.commit | workspace.fork | mr.create | recovery.fork | version.rollback | ...",
  "ok": true,
  "error_code": null,
  "cluster_epoch": 42,
  "authority_scope": "CANONICAL | RECOVERY_FORK_ONLY",
  "raft_index": 120491,
  "elapsed_ms": 3.4,
  "result": {}
}
```
Fixed exit codes: `0` ok, `2` invalid args/schema, `3` CAS/conflict (`EAGAIN`/stale `expected_head`), `4` auth/permission (`EACCES`/`EPERM`), `5` transient/overloaded (`ServiceErrc::overloaded`), `77` unqualified test env.

### 3.2 Full 64-Bit Inode Partition & `.hfs/` Virtual Tree (`VER-001`, `VER-006`, `VER-011`, `GIT-014`)
- **Canonical real / backing inodes (`00:...`)**: `1 <= ino < 2^62` (strictly frozen before first v2.0 allocation!).
- **Injective read-only overlay exposed inodes (`01:slot:20:lower_id:42`)**: `2^62 <= ino < 2^63` (`0%` collision, zero Raft writes on `lookup`/`stat`/`readdir`; preserved unchanged across copy-up!).
- **Reserved `.hfs/` virtual inodes (`1:kind:3:hash60`)**: `2^63 <= ino < 2^64` (omitted from ordinary `readdir()`; reachable via explicit `lookup(".hfs")`; strictly read-only `EROFS` on writes):
  - `kind=0` `.hfs/` root, `kind=1` `versions/<file>`, `kind=2` historical `VersionRecord` file, `kind=3` `deleted/<file>@<seq>`, `kind=4` `snapshots/<snap>`, `kind=5` `tags/<tag>` & `branches/<branch>`, **`kind=6` `.hfs/repository/{refs,commits,merge-requests,checks,artifacts,recovery}`** (Wave-6 Monorepo/Recovery read-only projection).
  - Virtual-tree lookups register an `OpenVersionPin` / `open_pins` lease on `open()` and release on `release()` or session tombstone.

### 3.3 Concrete 32-Agent & 10M-File Monorepo Rollout Protocol (`VER-007`, `GIT-015`)
1. Seed a 100k-file (and Wave-6 10M-file) monorepo + shared `ccache` build cache inside HarnessFS.
2. Execute 32 concurrent `hfs workspace fork` / `cow_fork_tree` calls -> assert p99 `< 5 ms` (100k) / `<= 20 ms` (10M), Raft command `<= 512 B`, `0` copied payload bytes, and **`0` per-entry Raft mutations during cold `find`/`stat`**.
3. Run 32 parallel isolated patch + compile + test rollouts; commit passing patches via atomic `hfs repo commit --scope ...` -> `hfs mr create` -> Merge Train; roll back failed agents via `hfs version rollback` / workspace reset (`< 10 ms`, preserving failed lineage).
4. Compute `O(changed * log F * d)` `HFDT`/`HFMB` JSON Merkle diff (`0` unchanged data bytes read), verify stock `git clone --filter=blob:none` & `git fsck`, and confirm zero cross-sandbox leakage.

---

## 4. Community v2.0 -> Enterprise `HFS-E-0001` Promotion Capsule & Wave-6 Edition Governance (`M-050`, `M-055`, `M-060`)

1. **Immutable Community v2.0 Promotion Capsule (`M-050`, UNCHANGED by Wave 6!)**:
   - `capsule_schema: "harnessfs.community_promotion_capsule.v2"`, `final_master_gate_id: "M-050"`, `required_format_features: "0x000000000000000f"`, `validated_storage_node_range: [2, 4]`, Ed25519 signature over `git_commit`, `git_tree`, `blueprint_structural_digest`, `final_loc_reconciliation_digest`, `deb_sha256`, `binary_sbom_sha256`, `tier_receipts {T0, T1, T2}` (zero exit-`77`), and 5-tuple CAS for `Artifacts/execution/blueprint_state.yaml`.
2. **`HFS-E-0013` WORM/Compliance Dry-Run Gate (`VER-007`)**:
   - Signed C11 ABI v2 retention hook (`PLT-004`) asserting WORM legal-hold blocks `prune_versions` without mutating `'HFVR'` v2 / `'HFMB'` v2, disabling hook restores byte-identical Community behavior, and expired entitlement NEVER blocks read/scrub/repair/backup.
3. **Wave-6 Successor Admission & Edition Law (`M-055`, `M-060`)**:
   - `M-055` verifies the accepted immutable `M-050` capsule BEFORE admitting any Wave-6 item.
   - Community retains `2..4` storage nodes (`K=2, N=4` fits Community size under explicit feature opt-in); **`mesh` (`K >= 3, N = 2^K >= 8`)** is governed as an explicit opt-in research/qualification profile (or admitted under Enterprise `5..N_validated` via `edition::admission` without abusing metadata-witness loopholes!).
