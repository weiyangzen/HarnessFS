# HarnessFS v2 / v2.1 Verification Boundary Checker, Anti-Gaming Oracles, Agent CLI & Enterprise Handoff Specification

> Governs `PLT-000`, `PLT-004`, `PLT-005`, `PLT-012`, `PLT-014..018`, `VER-006`, `VER-007`, `GIT-014`, `GIT-015`, `MESH-015`, `MESH-016`, `M-010`, `M-020`, `M-030`, `M-050`, `M-055`, `M-060`, `M-061`.

---

## 1. Dynamic Ownership-Aware Multilingual Boundary Checker & Baseline Ratchet (`PLT-000`, `PLT-014`, `V21-GRILL-R2-07/08/15`)

Implemented in `tools/build/verify_module_boundaries.py` (with `boundaries.code_extensions: [".c", ".cc", ".cpp", ".h", ".hpp", ".rs", ".py", ".cmake"]` in `Docs/refactor/blueprint_stack.json`):

1. **Architectural Ownership vs. Edit Ownership (`V21-GRILL-R2-08`)**: Separate edit ownership from static architectural role by applying **longest-component-prefix classification** against `stack_ir.json`, rejecting equal-specificity role ambiguity (cleanly classifying the 10 legacy `HFS-C-0039`/`HFS-C-0035` files as `sec`/`ha` rather than broad `plt` harvest!), and restricting harvest exemptions strictly to explicitly enumerated executable composition targets (`PLT-007`, `PLT-008`, `PLT-009`, `PLT-012`, `PLT-016`, optional `PLT-017`). Reject any unowned source/header file.
2. **Multilingual Graph Extraction (`V21-GRILL-R2-15`)**:
   - **C/C++**: Extract `E_cmake` from `hfs-module.cmake` + **resolved compiler depfiles (`-MD`/`-MF`)** (normalizing relative includes & aliases, not raw `compile_commands.json` alone!).
   - **Rust**: Run `cargo metadata --offline --locked --no-deps` to audit workspace crate edges.
   - **Python**: Audit AST `import`/`from` statements in `tools/` against allowed tooling-only imports; reject unapproved executable source extensions.
3. **Frozen Baseline Forbidden-Edge Ratchet (`V21-GRILL-R2-07`)**: Because baseline `v0.1.0` contains **32 existing cross-leaf includes** (e.g. `src/namespace/core/` -> `client_core` retired in `VER-001` at L3), `M-010` freezes the exact 32-edge baseline allowlist with one explicit retirement owner per edge:
   - **`M-010` (`L1`)**: `0` NEW forbidden edges; `0` cycles outside allowlist; `<= 32` legacy allowlisted edges.
   - **`M-020` (`L2`)**: `0` `ha`/`perf`/`sec` cross-leaf edges; only `L3` `ver` allowlisted edges remain.
   - **`M-030` (`L3`) & `M-040` (`L4`) & `M-050` (`L5`) & `M-060`/`M-061` (`L6`)**: **`0` forbidden `leaf -> leaf` edges, `0` non-harvest `plt -> leaf` edges, `0` SCC cycles (Tarjan)** repo-wide!
   - `cmake_language(DEFER)` ratchet: frozen 9-path allowlist at `L0` -> `<= 1` (`0` in `src/`) at `M-040` -> **`0` repo-wide** at `M-050`/`M-060`.

---

## 2. Anti-Gaming Oracle Contract & Signed Qualification Profile Manifest (`PLT-005`, `PLT-015`, `V21-GRILL-R2-04/05/95`)

1. **Strict Pre-Harvest vs. Post-Harvest Test Separation (`V21-GRILL-R2-04/05`)**: Pre-harvest leaf items (`HA-001..004/009/011..013`, `PERF-001..005`, `SEC-002..006/008/010`, `VER-001..006/008..011`, `GIT-001..014`, `MESH-001..014`) verify via non-shipped standalone unit/property/contract harness executables over DI ports & loopback transports. ALL **live shipped `hfsd`/`hfs` binary** acceptance scenarios run strictly AFTER their required `harvest: true` composition (`PLT-008`, `PLT-009`, `PLT-012`, `PLT-016`, `PLT-017` -> `HA-008`, `PERF-006/007`, `SEC-007`, `VER-007`, `GIT-015`, `MESH-015`, `MESH-016`).
2. **Zero Exit-0 Skips (`exit 77`) + Signed `T2`/`T2+` Profile Manifest (`V21-GRILL-R2-95`)**: Missing KVM, `/dev/fuse`, `dm-flakey`, `T2` 4-node lab, or `T2+` scale lab MUST exit `77`. A signed machine-readable qualification profile manifest (`Docs/refactor/specs/w6_profiles.md` + `compatibility/w6/qualification_profiles.json`) enumerates exact required `(K, physical_node_count, authority_mode, fault_cells)` per release claim; `M-050` and `M-060`/`M-061` reject any missing or exit-`77` cell in the declared profile. Simulation NEVER substitutes for physical `T2+` production readiness.
3. **Real Live Multi-Process Evidence & Zero Substitution**: Every post-harvest `T1` cluster test asserts `>= 3` live `hfsd` PIDs, `ESTAB` TCP sockets, TLS 1.3 counters, `fdatasync >= 1` per durable commit, and zero `nfs`/`mdadm`/`losetup` mounts, `::system(`, `popen(`, or `HFS_DEFER_FILE_DURABILITY`.
4. **Live Model Trace Conformance + Finite Bounded `model/w6/` State Space (`PLT-015`, `V21-GRILL-R2-100`)**: C++ `hfsd` emits deterministic NDJSON traces replayed against Rust `model/*` and `model/w6/` checking all **13 formal invariants** (`CanonicalSingleHistory`, `AtomicRefSetPublication`, `NoDanglingCommittedObject`, `NoUnauthorizedScopeTransition`, `NoUnsealedDurabilityClaim`, `NoCrossEpochReplay`, `NoRecoveryToCanonicalEscalation`, `NoReachableObjectDeletion`, `NoTombstoneResurrection`, `NoApprovalReuseAcrossRevision`, `NoDuplicateRecoverySigner`, `NoNonceReuse`, `PreserveAllImportedRecoveryHeads`) with explicit finite bounds on `N=4, K=2` dual-island exploration (max depth, symmetry reduction, visited-state coverage counters, reproducible counterexample traces).
5. **Honest Benchmark Separation**: Separate cold/warm caches, native FUSE vs Git serialization, O(1) descriptor creation vs `Ω(N)` enumeration, logical vs physical bytes, metadata RAM vs total disk, and `COMMITTED` vs `SOVEREIGN_SEALED` latency.

---

## 3. Normative Agent-Harness & Monorepo CLI / FUSE Contract (`PLT-012`, `PLT-016`, `V21-GRILL-R2-57/58/96/97`)

### 3.1 Preserved `hfs.cli.v2` (Community v2.0) + Additive `hfs.cli.v2.1` (Wave-6)
- **Community `hfs.cli.v2` (`PLT-012`, UNCHANGED!)**: Retains exact `schema_version: "hfs.cli.v2"`, `exit_code`, `cluster_uuid`, `command`, `ok`, `error`, `cluster_epoch`, `raft_index`, `elapsed_ms`, `data` for all Community commands (`status`, `explain`, `disk`, `policy`, `version *`, `snapshot *`, `backup`, `restore`, `recover-quorum`, `upgrade`, `security *`, `migrate-v01-to-v2`).
- **Wave-6 Additive `hfs.cli.v2.1` (`PLT-016`, `V21-GRILL-R2-57/58/97`)**: Preserves `hfs.cli.v2` verbatim when Wave-6 bits are disabled (`0x0F`); adds optional `authority_scope`, **lossless `path_b64`** (plus optional escaped display string for non-UTF8 filenames), and **decimal-string encoding for all `u64` identities/epochs/inodes/sequences** (avoiding IEEE-754 53-bit truncation on `01:20:42` overlay inodes!).
- **Git Stdio Exemption (`V21-GRILL-R2-58`)**: `hfs git serve --stdio` reserves `stdout` strictly for Git pkt-line binary bytes (NEVER emitting JSON on `stdout`; structured diagnostics go to `stderr` or dedicated admin fd).
- Fixed exit codes: `0` ok, `2` invalid args, `3` CAS/conflict, `4` auth/permission, `5` transient/overloaded, `77` unqualified env.

### 3.2 Full 64-Bit Inode Partition & `.hfs/` Virtual Tree (`VER-001`, `VER-006`, `VER-011`)
- **`is_canonical`** (`00:...`): `1 <= ino < 2^62`.
- **`is_overlay_exposed`** (`01:slot:20:lower_id:42`): `2^62 <= ino < 2^63` (zero Raft writes on `lookup`/`stat`/`readdir`, preserved across copy-up).
- **`is_virtual`** (`1:...`): `2^63 <= ino < 2^64` backed by bounded per-mount in-memory virtual-node table (`0` `cf_overlays` writes on lookup; `EROFS` on writes; omitted from ordinary `readdir()`): `kind=0..5` (Community v2.0 `.hfs/{versions,deleted,snapshots,tags,branches}`) + `kind=6` (Wave-6 `.hfs/repository/{refs,commits,merge-requests,checks,artifacts,recovery}`). Preflight upgrade scan detects any pre-existing user `.hfs` entry and requires explicit relocation or fails closed (`V21-GRILL-R2-39`).

### 3.3 Standalone Community Rollout (`VER-007`, `V21-GRILL-R2-96`) vs. Additive Wave-6 Forge Rollout (`GIT-015`)
- **Community v2.0 Protocol (`VER-007`, L5 — ZERO Wave-6 commands!)**: Seeds 100k-file repo + shared `ccache`, executes 32 concurrent `cow_fork_tree` (`< 5 ms`, `<= 512 B` Raft body, `0` copied payload bytes, `0` cold-lookup Raft mutations), runs isolated patch+compile+test rollouts, rolls back failed runs via `hfs version rollback` (`< 10 ms`), computes `hfs version diff --json` (`O(changed * log N)`), and verifies zero cross-sandbox leakage.
- **Wave-6 Forge Protocol (`GIT-015`, L6)**: Extends to 10M-file `hfs workspace create/fork` (`p99 <= 20 ms`, `<= 512 B` Raft, `0` cold-lookup Raft writes, `0` `st_ino` collisions across 1,000 overlays), atomic `hfs repo commit --scope`, `hfs mr create` + trusted `CODEOWNERS` + Merge Train + stock `git clone --filter=blob:none`/`tree:0` + `git fsck`.

---

## 4. Authoritative Community `HFS-C-0060` -> Enterprise `HFS-E-0001` Handoff & Successor Generation Governance (`V21-GRILL-R2-77..85/98`)

1. **Authoritative Two-Stage Community Promotion (`M-050 -> HFS-C-0060 -> HFS-E-0001`, `V21-GRILL-R2-77/78/79/98`)**:
   - `M-050` is the **Refactor Qualification Gate** writing immutable qualification evidence at `Docs/releases/community/v2.0-release.md` + `Artifacts/evidence/refactor_v20/m050_qualification.yaml` (with detached `.sig`), which feeds the authoritative Community terminal gate **`HFS-C-0060`** (`final_master_gate_id = "HFS-C-0060"` as strictly required by `Docs/HarnessFS_Enterprise_Blueprint.md:404`!).
   - Follows Design Spec §0's **non-self-referential two-stage envelope**: Stage 1 writes and `fsync`s the counted immutable release manifest (excluding its own LOC reconciliation digest) covering full `HFS-E-0001` inheritance inputs (`required_format_features: 0x0F`, `validated_storage_node_range: [2, 4]`, `core_sha`, registry lock, absence report, license/notice provenance, `T0+T1+T2` receipts); Stage 2 independently computes `final_loc_reconciliation.yaml` and emits the external signed post-state index (`Artifacts/evidence/HFS-C-0060/post_state_index.yaml` + `.sig`) before the controller performs the atomic 5-tuple CAS on `Artifacts/execution/blueprint_state.yaml`.
2. **Neutral Community Retention Hook Dry-Run (`PLT-004`, `VER-007`, `V21-GRILL-R2-85`)**:
   - `PLT-004` defines a neutral, fail-safe C11 ABI v2 **retention-policy extension hook** (`hfs_retention_policy_v2`); `VER-007` runs a synthetic compatibility dry-run proving legal-hold hooks block `prune_versions` without mutating `'HFVR'`/`'HFMB'`, unloading restores byte-identical Community behavior, and expired entitlements never block read/scrub/repair/backup (explicitly labeled compatibility testing, not Enterprise `HFS-E-0013` acceptance).
3. **Public Successor Generation & Edition Admission Law (`M-055`, `PLT-018`, `V21-GRILL-R2-80/81/82/84`)**:
   - Wave 6 executes as an **explicitly admitted public successor generation** (separate selector epoch, evidence namespace `Artifacts/w6/`, and release manifest preserving the immutable Community v2.0 tree and Enterprise inheritance lock!).
   - **Zero Fifth-Node Bypass (`V21-GRILL-R2-81`)**: Every product storage mutation — including staging enrollment and `REHYDRATE` — MUST pass signed `edition::admission` (`PLT-018`): Community remains strictly `2..4` storage nodes (and `<= 3` voters unless Enterprise 5-voter/wide-committee policy is admitted); `N >= 8` (`K >= 3`) requires either signed Enterprise `5..N_validated` admission or runs strictly inside non-release isolated simulation/lab test harnesses (`T2+`).
