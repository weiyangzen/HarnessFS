# HarnessFS v2 Verification, Anti-Gaming, Agent-Harness & Enterprise Handoff Specification

> Governs `PLT-000`, `PLT-005`, `PLT-012`, `HA-008`, `PERF-007`, `SEC-007`, `VER-006`, `VER-007`, `M-000..M-050`.

---

## 1. Full 32-Module CMake + `#include` Boundary-Checker Algorithm (`M-010` / `M-020`)

`tools/build/verify_module_boundaries.py` runs in `T0` on every commit and enforces zero architectural backsliding across ALL 32 `src/*` directories:

1. **Complete Ownership Map (Fail-Closed)**: Load `Docs/refactor/blueprint_stack.json` and map every `hfs_add_cpp_module(NAME ...)` and every `.cc`/`.c`/`.h`/`.hpp` file under `src/` and `include/harnessfs/` to exactly one domain bucket in `{plt, plt_harvest, ha, perf, sec, ver}` via `owned_paths`. Any unowned product file fails closed with exit `1`.
2. **Dual Graph Extraction**:
   - **CMake link graph**: Parse every `hfs-module.cmake` for `MODULE_DEPENDENCIES` and `target_link_libraries` (also validating the `cmake_language(DEFER)` ratchet allowlist: `<= 9` at `L0`, `<= 1` at `M-040`, `0` at `M-050`).
   - **Header include graph**: Regex-scan every non-comment `#include [<"]harnessfs/([^/">]+)/` across all product sources and headers.
3. **Hard Invariants**:
   - **Zero `leaf_i -> leaf_j` (`i != j`) edges** across both CMake and `#include` graphs.
   - **Zero `plt (non-harvest) -> leaf_*` edges** (only `plt_harvest` roots `PLT-007`, `PLT-008`, `PLT-009`, `PLT-012` may depend on leaves).
   - **Zero cycles** via Tarjan SCC decomposition over the complete module graph.
   - **Pure Ports Rule**: `include/harnessfs/platform/ports/` may `#include` ONLY C++ standard headers, `harnessfs/format/`, `harnessfs/platform/crypto/`, and `harnessfs/platform/cluster/`.

---

## 2. Anti-Gaming Oracle Contract (`T0` / `T1` / `T2`)

Every acceptance gate in `verify/gates/*.sh` MUST obey five non-negotiable anti-gaming checks:

1. **Strict Exit-`77` Environment Honesty**: Any `T1` (Linux KVM `dm-flakey`/netns/FUSE3) or `T2` (4-node 25GbE NVMe bare-metal lab) gate run on an unqualified host MUST exit **`77` (`UNQUALIFIED_ENV`)**, NEVER `0`. `M-050` fails closed if any required gate exited `77` or lacks a signed receipt covering `T0 + T1 + T2`.
2. **Real Multi-Process & Network Proof**: `M-020`, `HA-001`, `HA-008`, and `SEC-002` assert `>= 3` distinct live `hfsd` PIDs and `ESTAB` TCP sockets (`ss -tnp`) during cluster tests — rejecting single-process in-memory loopback mocks.
3. **Zero Backdoor / Zero Durability-Bypass Binary Audit**: `M-000` and `M-040` run static grep (`0` `::system(`/``std::system(`/``popen(` in `src/`) + binary symbol/string inspection (`nm`/`strings` on `/usr/bin/hfsd` asserting `0` references to `RESULT_BASE`, `HFS_DEFER_FILE_DURABILITY`, or `HFS_ALLOW_FILE_DEVICE`) + `strace -e trace=fdatasync,fsync` asserting `> 0` durable syncs per committed write/fsync boundary.
4. **Zero Storage-Substitution Proof (`HA-008`)**: During 4-host RAID5/RAID6 verification, the oracle parses `/proc/mounts` and `/proc/mdstat` on every host and fails closed if any test path traverses `nfs`, `nfs4`, `mdadm` (`/dev/md*`), or `losetup` (`/dev/loop*`) backing devices.
5. **Live Formal-Model Trace Conformance (`PLT-005`, `HA-008`, `VER-007`)**: `hfsd --trace-ndjson=<path>` emits deterministic NDJSON records `{seq, ts_mono_ns, node_id, op, args, result_errno, state_digest}` replayed offline against `model/{core,namespace,publication,session,replay}` asserting `0` divergences across `>= 10,000` live ops.

---

## 3. Agent-Harness Native CLI (`hfs --json`), Virtual Inodes & 32-Agent Rollout Protocol

HarnessFS enforces **zero extra daemons and zero shipped Python** (`Docs/HarnessFS_Design_Specification.md:138-140, 210`). AI-agent orchestrators and MCP tools interact solely via POSIX `.hfs/`, `FICLONE`/`copy_file_range`, virtual xattrs, and `hfs ... --json`:

### 3.1 Canonical `hfs --json` Envelope (`PLT-012`)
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
Fixed process exit codes: `0` success, `2` CLI/validation error, `3` optimistic CAS/`ESTALE`/`EAGAIN` retryable conflict, `4` authn/authz/permission denied, `5` quorum/service unavailable, `77` unqualified test environment.

### 3.2 Collision-Free `.hfs/` Virtual Inodes (`VER-006`)
- Persisted namespace inodes occupy `bit 63 == 0` (`1 .. 2^63 - 1`).
- Virtual read-only `.hfs/` entries occupy `bit 63 == 1`:
  `virtual_ino = (BLAKE3("HFS-VINO-v2\0" || parent_ino || kind_tag || version_id_or_name)[0..7]) | (1ULL << 63)`
  backed by a bounded per-mount collision table so virtual historical views can never alias live inodes in kernel `InodeCache`.

### 3.3 Deterministic 32-Way SWE-Bench / Coding-Agent Rollout Protocol (`VER-006`, `VER-007`)
1. **Setup**: Mount `/hfs`; populate one shared immutable Git mirror (`/hfs/mirrors/repo.git`), one shared build/compiler cache (`/hfs/cache/ccache`), and one 100,000-file checked-out workspace (`/hfs/workspaces/base`), then run `hfs version checkpoint /hfs/workspaces/base --tag pre-run --json`.
2. **Parallel Fan-Out**: Spawn 32 concurrent agents running `hfs version fork /hfs/workspaces/base@pre-run /hfs/workspaces/agent-{01..32} --json` (`< 5 ms` per fork, `<= 512 B` Raft command, `< 1 MiB` extra raw quota).
3. **Isolated Rollout & Sub-10ms Rollback**: Each agent edits files and runs tests independently; failed trajectories execute `hfs version restore /hfs/workspaces/agent-k --to pre-run --apply --json` (`< 10 ms`, `0` data bytes copied, failed trajectory preserved under `parent_version_id` for post-mortem diffing).
4. **Merkle Diff & Atomic Promotion**: Orchestrator inspects `hfs version diff /hfs/workspaces/base@pre-run /hfs/workspaces/agent-win --extents-only --json` (`O(changed * log N)`), then atomically promotes the winning branch via CAS `hfs version branch move /hfs/workspaces/base main --expected-old <vid> --to <win_vid> --json`.

---

## 4. Community `v2.0` -> Enterprise `HFS-E-0001` Promotion Capsule Contract (`M-050`, `VER-007`)

To keep the sealed 67-item `Docs/HarnessFS_Enterprise_Blueprint.md` cleanly promotable (`HFS-E-0001` import + `HFS-E-0013` WORM retention) with zero Community regression:

1. **Signed Promotion Capsule (`Artifacts/releases/community-v2.0/promotion_capsule.yaml` + `.sig`)**:
   - `schema_version: harnessfs.community_promotion_capsule.v2`
   - `final_master_gate_id: M-050` (bridging legacy `HFS-C-0060`)
   - `core_sha` (exact git commit SHA), `blueprint_structural_digest`, `accepted_checklist_state_digest`, `validation_registry_sha256`
   - `required_format_features: "0x000000000000000f"`, `validated_storage_node_range: [2, 4]`
   - `deb_sha256`, `binary_sbom_sha256`, `public_export_clean_rebuild_receipt_sha256`
   - `tier_receipts`: `{T0_sha256, T1_sha256, T2_sha256}` (all passing, zero exit-`77`)
   - `community_drain_absence_report_sha256` + exact 5-tuple CAS specification for `Artifacts/execution/blueprint_state.yaml` and `Artifacts/evidence/community_phase_handoff/promotion_cas_result.yaml`
2. **`HFS-E-0013` WORM/Compliance Dry-Run Gate (`VER-007`)**:
   - Registers a signed test C11 ABI v2 retention hook (`PLT-004`) asserting: (a) WORM legal-hold policies block `prune_versions` without mutating `'HFVR'` v2 or `'HFMB'` v2 formats, (b) disabling/unloading the hook restores byte-identical Community behavior, and (c) expired/missing Enterprise entitlement NEVER blocks reading, scrubbing, repairing, or backing up existing data (`Docs/HarnessFS_Enterprise_Blueprint.md:917`).
