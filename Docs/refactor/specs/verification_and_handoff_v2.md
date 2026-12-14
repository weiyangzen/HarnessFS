# HarnessFS v2 / v2.2 Verification Boundary Checker, Anti-Gaming Oracles, Agent CLI & Enterprise Handoff Specification

> Governs `PLT-000`, `PLT-004`, `PLT-005`, `PLT-012`, `PLT-014..016`, `PLT-018`, `VER-006`, `VER-007`, `GIT-014`, `GIT-015`, `HRAID-010..012`, `M-010`, `M-020`, `M-030`, `M-040`, `M-050`, `M-055`, `M-060`.

---

## 1. Dynamic Ownership-Aware Multilingual Boundary Checker & Edge-by-Edge Baseline Ratchet (`PLT-000`, `PLT-014`)

Implemented in `tools/build/verify_module_boundaries.py` (with `boundaries.code_extensions: [".c", ".cc", ".cpp", ".h", ".hpp", ".rs", ".py", ".cmake"]` in `Docs/refactor/blueprint_stack.json`):

1. **Architectural Ownership vs. Edit Ownership**: Separate edit ownership from static architectural role by applying **longest-component-prefix classification** against `stack_ir.json`, rejecting equal-specificity role ambiguity (cleanly classifying the 10 legacy `HFS-C-0039`/`HFS-C-0035` files as `sec`/`ha` rather than broad `plt` harvest!), and restricting harvest exemptions strictly to the **5 explicitly enumerated executable composition targets (`PLT-007`, `PLT-008`, `PLT-009`, `PLT-012`, `PLT-016`)**. Reject any unowned source/header file.
2. **Multilingual Graph Extraction**:
   - **C/C++**: Extract `E_cmake` from `hfs-module.cmake` + **resolved compiler depfiles (`-MD`/`-MF`)** (normalizing relative includes & aliases, not raw `compile_commands.json` alone!).
   - **Rust**: Run `cargo metadata --offline --locked --no-deps` to audit workspace crate edges.
   - **Python**: Audit AST `import`/`from` statements in `tools/` against allowed tooling-only imports; reject unapproved executable source extensions.
3. **Exact Edge-by-Edge Baseline Forbidden-Edge Ratchet**: Baseline `v0.1.0` contains **32 existing cross-leaf includes** (`ver` edges retired in L3 `VER-001..005`, plus `2` legacy edges in `src/backup/export/export.cc:3` & `src/backup/inventory/inventory.cc:3` retired in L4 `HA-005`). `M-010` freezes the exact 32-edge baseline allowlist with one explicit retirement owner per edge:
   - **`M-010` (`L1`)**: `0` NEW forbidden edges; `0` cycles outside allowlist; `<= 32` legacy allowlisted edges.
   - **`M-020` (`L2`)**: `0` L2 `ha`/`perf`/`sec` cross-leaf edges; only allowlisted L3 `ver` edges + `2` L4 `src/backup/*` edges remain.
   - **`M-030` (`L3`)**: `0` `ver` cross-leaf edges; **at most the `2` allowlisted L4 `src/backup/{export,inventory}` edges** remain (retired by `HA-005` in L4).
   - **`M-040` (`L4`) & `M-050` (`L5`) & `M-060` (`L6`)**: **`0` forbidden `leaf -> leaf` edges, `0` non-harvest `plt -> leaf` edges, `0` SCC cycles (Tarjan)** repo-wide!
   - `cmake_language(DEFER)` ratchet: frozen 9-path allowlist at `L0` -> `<= 1` (`0` in `src/`) at `M-040` -> **`0` repo-wide** at `M-050`/`M-060`.

---

## 2. Anti-Gaming Oracle Contract, Wave Barrier & Signed Qualification Profiles (`PLT-005`, `PLT-015`, `M-055`)

1. **Scheduler-Enforced Wave-Layer Barrier**: Even where `leaf` items only declare direct `plt`/same-leaf `depends_on` (preserving `leaf ↛ leaf`), the execution controller enforces a strict **layer execution barrier**: Master gate `M-0{k-1}0` (`L_{k-1}`) MUST commit and pass before dispatching ANY `L_k` item (`M-000` -> `L1`, `M-010` -> `L2`, `M-020` -> `L3`, `M-030` -> `L4`, `M-040` -> `L5`, `M-050` -> `HFS-C-0060` -> `M-055` -> `L6` -> `M-060`).
2. **Strict Pre-Harvest vs. Post-Harvest Test Separation**: Pre-harvest leaf items (`HA-001..004/007/009/011..013`, `PERF-001..005`, `SEC-002..006/008/010`, `VER-001..006/008..011`, `GIT-001..014`, `HRAID-001..011`) verify via non-shipped standalone unit/property/contract harness executables over DI ports & loopback transports. ALL **live shipped `hfsd`/`hfs` binary** acceptance scenarios run strictly AFTER their required `harvest: true` composition (`PLT-008`, `PLT-009`, `PLT-012`, `PLT-016` -> `M-040`, `HA-008`, `PERF-006/007`, `SEC-007`, `VER-007`, `GIT-015`, `HRAID-012`).
3. **Zero Exit-0 Skips (`exit 77`) + `M-055`-Owned Signed Qualification Manifest**: Missing KVM, `/dev/fuse`, `dm-flakey`, `T2` 4-node lab, or `T2+` scale lab MUST exit `77`. **`M-050`** strictly governs Community `2..4`-node profiles (including default 4-node plain 1D RAID-5 `3+1` and 3-node `2+1`). **`M-055`** owns and freezes the signed machine-readable Wave-6 manifest (`Docs/refactor/specs/w6_profiles.md` + `compatibility/w6/qualification_profiles.json`, validated by `PLT-014` and bound by `HRAID-010`) enumerating exact qualified `(cell_geometry, shard_bytes, physical_node_count, domain_layout, fault_cells)` per production release claim (`T2` 4-node physical vs `T2+` `8`/`16`/`64`/multi-cell physical scale cells); `M-060` rejects any missing or exit-`77` cell in the declared profile. Simulation NEVER substitutes for physical `T2+` production readiness.
4. **Real Live Multi-Process Evidence & Zero Substitution**: Every post-harvest `T1`/`T2` cluster test asserts `>= 3` live `hfsd` PIDs, `ESTAB` TCP sockets, TLS 1.3 counters, `fdatasync >= 1` per durable commit, and zero `nfs`/`mdadm`/`losetup` mounts, `::system(`, `popen(`, or `HFS_DEFER_FILE_DURABILITY`.
5. **Live Model Trace Conformance + Finite Bounded `model/w6/` State Space (`PLT-015`)**: C++ `hfsd` emits deterministic NDJSON traces replayed against Rust `model/*` and `model/w6/` checking all **12 Wave-6 formal invariants** (`CanonicalSingleHistory`, `AtomicRefSetPublication`, `NoDanglingCommittedObject`, `NoReachableObjectDeletion`, `NoTombstoneResurrection`, `NoApprovalReuseAcrossRevision`, `CommutativeGF256ParityOfParities`, `ExactProductStoppingSetBound`, `NoPrematureSourceDeletionDuringRestripe`, `StrictAppendQCompatibilityGuard`, `SingleCanonicalNamespaceRangeOwner`, `NoHotDurabilitySlaOverclaim`) with explicit finite bounds, visited-state coverage counters, and reproducible counterexample traces.
6. **Honest Benchmark Separation**: Separate cold/warm caches, native FUSE vs Git serialization, O(1) descriptor creation vs `Ω(N)` enumeration, HOT replication vs COLD full-stripe WA (`WA_lifecycle`), single-disk repair `min_i(s_i - p_i)` reads vs full-cell rebuild, and guaranteed `F_any = d_min - 1` vs empirical Monte Carlo random-peeling survival.

---

## 3. Normative Agent-Harness, Monorepo & Topology Advisor CLI / FUSE Contract (`PLT-012`, `PLT-016`, `HRAID-010`)

### 3.1 Exact Frozen `hfs.cli.v2` (Community v2.0) + Additive `hfs.cli.v2.1` (Wave-6)
- **Community `hfs.cli.v2` (`PLT-012`, FROZEN BYTE-FOR-BYTE!)**: Exact immutable envelope preserved verbatim from Community v2.0:
  ```json
  {
    "schema_version": "hfs.cli.v2",
    "command": "version.fork",
    "ok": true,
    "exit_code": 0,
    "error_code": "",
    "cluster_uuid": "0194b8c2-...",
    "cluster_epoch": 7,
    "raft_index": 419284,
    "data": {}
  }
  ```
- **Wave-6 Additive `hfs.cli.v2.1` (`PLT-016`, `HRAID-010`)**: Preserves `hfs.cli.v2` verbatim when Wave-6 bits are disabled (`0x0F`); introduces new fields strictly under `schema_version: "hfs.cli.v2.1"` (`authority_scope`, `elapsed_ms`, **lossless `path_b64`** + optional escaped display string for non-UTF8 paths, and **decimal-string encoding for all `u64` identities/epochs/inodes/sequences** to avoid IEEE-754 53-bit truncation on `01:20:42` overlay inodes). Exposes Forge commands (`hfs workspace`, `hfs repo`, `hfs mr`) AND Product-RAID Topology Advisor & Transition commands:
  - `hfs topology recommend --nodes N --drives-per-node D ... --json` (returns deterministic Pareto frontier, ranked winner, input digest, spec/truth SHA-256, exact metrics, rejection codes, residual risks, or `NEEDS_INPUT`)
  - `hfs topology explain --geometry ... --json` (audits any customer geometry, domain mapping, and `d_min`/`R_repair`/`WA_lifecycle`)
  - `hfs topology plan-switch --from ... --to ... --json` & `hfs topology switch --plan-uuid ... --json` (plans/executes `HFPT` `RESTRIPE`/`APPEND_Q`/`DROP_Q`/`CELL_MOVE`)
- **Git Stdio Exemption**: `hfs git serve --stdio` reserves `stdout` strictly for Git pkt-line binary bytes (NEVER emitting JSON on `stdout`; diagnostics go to `stderr` or dedicated admin fd).
- Fixed exit codes: `0` ok, `2` invalid args, `3` CAS/conflict, `4` auth/permission, `5` transient/overloaded, `77` unqualified env.

### 3.2 Full 64-Bit Inode Partition & `.hfs/` Virtual Tree (`VER-001`, `VER-006`, `VER-011`)
- **`is_canonical`** (`00:...`): `1 <= ino < 2^62`.
- **`is_overlay_exposed`** (`01:slot:20:lower_id:42`): `2^62 <= ino < 2^63` (zero Raft writes on `lookup`/`stat`/`readdir`, preserved across copy-up with persisted checked monotonic non-zero `exposed_generation`).
- **`is_virtual`** (`1:...`): `2^63 <= ino < 2^64` backed by bounded per-mount in-memory virtual-node table (`0` `cf_overlays` writes on lookup; `EROFS` on writes; omitted from ordinary `readdir()`): `kind=0..5` (Community v2.0 `.hfs/{versions,deleted,snapshots,tags,branches}`) + `kind=6` (Wave-6 `.hfs/repository/{refs,commits,merge-requests,checks,artifacts}` and `.hfs/topology/{geometry,transitions}`). Preflight upgrade scan detects any pre-existing user `.hfs` entry and requires explicit relocation or fails closed.

### 3.3 Standalone Community Rollout (`VER-007`) vs. Additive Wave-6 Forge & Product-RAID Rollouts (`GIT-015`, `HRAID-012`)
- **Community v2.0 Protocol (`VER-007`, L5 — ZERO Wave-6 commands!)**: Seeds 100k-file repo + shared `ccache`, executes 32 concurrent `cow_fork_tree` (`< 5 ms`, `<= 512 B` command body / `<= 1 KiB` framed Raft log entry, `0` copied payload bytes, `0` cold-lookup Raft mutations), runs isolated patch+compile+test rollouts, rolls back failed runs via `hfs version rollback` (`< 10 ms`), computes `hfs version diff --json` (`O(changed * log N)`), and verifies zero cross-sandbox leakage.
- **Wave-6 Forge Protocol (`GIT-015`, L6)**: Extends to 10M-file `hfs workspace create/fork` (`p99 <= 20 ms`, `<= 512 B` command body, `0` cold-lookup Raft writes, `0` `st_ino` collisions across 1,000 overlays), atomic `hfs repo commit --scope`, `hfs mr create` + trusted `CODEOWNERS` + Merge Train + stock `git clone --filter=blob:none`/`tree:0` + `git fsck`.
- **Wave-6 Product-RAID Protocol (`HRAID-012`, L6)**: Certifies Community 4-node plain RAID-5 (`3+1`) non-regression and Enterprise `8`/`16`/`64`/multi-cell online `d`-D & `RAID-5 <-> RAID-6` switching under `dm-flakey` and correlated domain outages while Forge workspaces read and commit continuously.

---

## 4. Authoritative Community `HFS-C-0060` -> Enterprise `HFS-E-0001` Handoff, Continuity Law & Successor Generation

1. **Exact Authoritative Two-Stage Community Promotion (`M-050 -> HFS-C-0060 -> HFS-E-0001`)**:
   - `M-050` is the **Refactor Qualification Gate** writing immutable qualification evidence at `Docs/releases/community/v2.0-release.md` + `Artifacts/evidence/refactor_v20/m050_qualification.yaml` (with detached `.sig`), feeding the authoritative Community terminal gate **`HFS-C-0060`** (`final_master_gate_id = "HFS-C-0060"` strictly per `Docs/HarnessFS_Enterprise_Blueprint.md:404-447` & `Docs/HarnessFS_Community_Blueprint.md:29-32,197-206,2008`!).
   - Inherits the **complete authoritative two-stage promotion sequence** (zero abbreviated steps!): Stage 1 freezes the audited acceptance patch, transitions canonical `[x]` state, and writes/`fsync`s the counted immutable release manifest (excluding its own LOC reconciliation digest) covering all `HFS-E-0001` inheritance inputs (`required_format_features: 0x0F`, `validated_storage_node_range: [2, 4]`, default 4-node plain 1D RAID-5 `3+1` policy without invalidating existing v2.0 RAID-6 compatibility records, `core_sha`, registry lock, absence report, license/notice provenance, `T0+T1+T2` Community receipts); Stage 2 independently computes **`Artifacts/execution/final_loc/community.yaml`** and has the external post-state principal emit **`Artifacts/evidence/HFS-C-0060/post_state_commit.yaml`** + `.sig`, verifying the exact durable 5-tuple CAS promotion-result record digest in `Artifacts/execution/blueprint_state.yaml`!
2. **Neutral Community Retention Hook Dry-Run (`PLT-004`, `VER-007`)**:
   - `PLT-004` defines a neutral, fail-safe C11 ABI v2 **retention-policy extension hook** (`hfs_retention_policy_v2`); `VER-007` runs a synthetic compatibility dry-run proving legal-hold hooks block `prune_versions` without mutating `'HFVR'`/`'HFMB'`, unloading restores byte-identical Community behavior, and expired entitlements never block continuity operations (explicitly labeled compatibility testing, not Enterprise `HFS-E-0013` acceptance).
3. **Public Successor Generation & Continuity vs. Net-Expansion Law (`M-055`, `PLT-018`)**:
   - **`M-055` Successor Admission**: Requires **verified terminal `HFS-C-0060` evidence** (`post_state_commit.yaml` + `community.yaml` + immutable predecessor digest) AND a separately admitted successor run with an independent selector epoch and evidence namespace (`Artifacts/w6/`) — never reopening a sealed Community lineage or competing with Enterprise `HFS-E-0001` promotion!
   - **Community 4-Node Limit + Enterprise Unlimited `2^K` + Strict Continuity Exemption (`Design Spec §321-327`)**: `PLT-018` strictly distinguishes:
     - **Net Expansion** (adding storage nodes beyond committed membership `> 4`, activating Enterprise `d`-D Product RAID `bits 9..11`, or adding federated cells toward unlimited `2^K`): REQUIRES active signed Enterprise entitlement admission (zero research-flag bypass in shipped product binaries; `N >= 8` without signed admission runs strictly in non-release isolated simulation/lab harnesses!).
     - **Continuity Operations** (normal writes on existing committed membership, 1-for-1 failed-node/disk replacement, online repair/scrub, evacuation, cluster shrinking, backup/restore, and key access): **ALWAYS authorized from previously committed membership** — an expired entitlement NEVER bricks existing data, writes, replacement, or recovery!
