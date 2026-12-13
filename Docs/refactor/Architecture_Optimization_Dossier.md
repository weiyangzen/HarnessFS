# HarnessFS v2 Architecture & Open-Ended Optimization Dossier

This dossier records the open-ended optimization trade-offs (`b3ehive v3.3.0`: Mode 1 `open` + Mode 1.X `ngp-boost` + Mode 2 `well-v1` + Mode 3 `blind-review`) across all 8 optimization dimensions of HarnessFS.

---

## 1. Why Four Extra Dimensions Were Discovered Beyond the Initial Four

The user requested open-ended optimization across **Performance**, **Security**, **High Availability**, **File Version Control**, and **any other critical directions**. Forensic code inspection of `HarnessFS v0.1.0` (`121aced`) uncovered **four indispensable companion dimensions** without which improvements in the original four would remain dead library code:

1. **Core Architecture & Real Distributed Wiring (`ARCH`)**: 59/85 C++ modules are unlinked; `hfsd` runs an echo loop and 128 MiB local RAM snapshot (`one_host`). Wiring the real distributed core is the prerequisite for every performance, security, HA, and versioning claim.
2. **Verification Honesty, Multi-Process Fault Oracles & Executable Benchmarks (`VERIF`)**: Synthetic zero-header failover tests, a self-contained Rust publication simulator, NFSv4.2+`mdadm` diagnostic substitution, and a zero-execution benchmark suite created a false green baseline (`94/103 [x]` on paper while `hfsd` had no networking).
3. **Build Dependency Lock, Packaging & Repo Hygiene (`BUILD`)**: `dependencies.v1.json` had `"cpp": []` while code `dlopen`ed `libfuse3`/`libisal` and hand-typed OpenSSL 3 ABI constants; `.deb` omitted `fuse3`/`libisal2` and shipped a `NOASSERTION` stub SBOM; 38.4 kLOC of `/home/sansha/` scripts and leaked LAN dumps polluted the repo.
4. **Agent-Harness Native Ergonomics & Edition Governance (`AGENT`)**: HarnessFS's core product purpose is CPU-heavy AI-agent/evaluation harness clusters (`Docs/HarnessFS_Design_Specification.md:1-15`), yet it lacked O(1) workspace checkpoints, parallel zero-copy COW sandbox forks, instant rollback with preserved failed lineage, and clean signed Community->Enterprise ABI promotion.

---

## 2. NGP-Boost Exploration Portfolio (`3 Good / 1 Bad / 1 Weird`, Zoo `Z = 5`)

### Round 1 Probing Candidates

| Slot | Role | Mechanism / Architectural Lineage | Treatment & Outcome Rationale |
|---|---|---|---|
| `r1_slot_1` | `good` (3x accel) | **Three-Tier Occam Platform Stack** (`top`/`plt`/`ha`/`perf`/`sec`/`ver`, `k+M+N = 13 < 28`, shared `hfs_crypto` + `hfs_wal` + `format v2` + `ffi v2` + `harvest: true` CLI) | Eliminates 12x CRC32C, 10x SHA-256, 4x WAL duplication, and guarantees zero sibling leaf path conflicts under `dag_ordered`. |
| `r1_slot_2` | `good` (3x accel) | **Vertical-Slice Wave Ordering (`W0 -> W5`)** (W0 Backdoor/Leak Stop-Bleeding → W1 Platform → W2 Live 3-Node Raft+mTLS+Store → W3 Fast Paths + File Versioning → W4 DR/Upgrade/CLI/Packaging → W5 Real Jepsen + A/B Benchmarks) | Guarantees every wave produces a bootable, mechanically testable cluster; prevents repeating `v0.1`'s 59-unwired-library anti-pattern. |
| `r1_slot_3` | `good` (3x accel) | **Dual-Key Content-Addressed File Versioning (`data_generation` + BLAKE3 `VersionId`)** + `HFMB` v2 (`child.generation <= block.generation`) + BLAKE3 `'HFSGCP'` v2 anti-resurrection GC + `.hfs/` hidden shadow tree + `FICLONE` | Preserves FUSE `InodeCache` monotonicity on rollback, delivers `O(log N)` COW sharing and `O(changed*log N)` Merkle diff, eliminates silent GC version loss and rollback resurrection races. |
| `r1_slot_4` | `bad` (inhibit `<=0.35`) | **Incremental Patch-On-Top of `one_host` + `HFS-C-00XX` DEFER Shims + Relaxed `>5000` LOC Monoliths** | **INHIBITED (Negative Repulsion Anchor)**: Preserves 128 MiB RAM serialization, static-constructor network listeners, unmaintainable task-ID directories, and unreviewable monoliths. Recorded in `ngp_inhibited.tsv` so later rounds never drift back toward wrapper shims. |
| `r1_slot_5` | `weird` (grace = 2) | **Agent-Native Branching Filesystem (Unified Raft MVCC + Zero-Copy Workspace DAG + Optional Embedded RocksDB Materializer + Live Rust Trace Oracle)** | High mechanism distance: treats AI-agent workspace checkpoints, parallel rollout forks (`cow_fork_tree`), and instant rollbacks as first-class Raft MVCC primitives alongside file-level versions, backed by continuous live trace replay against the existing 7,601-LOC Rust `model/*` crates. Protected by `grace_rounds = 2` for deeper Round 2/3 evaluation. |

---

## 3. Deep Design Trade-Offs by Dimension

### 3.1 Performance: Real Kernel Fast Paths vs. Portability
- **FUSE3 Multi-Threading & Caching (`PERF-001`)**: `fuse_session_loop_mt` + positive entry/attr TTL bounded by metadata capability lease expiry + `readdirplus` + `write_buf` + `O_DIRECT` + inline `std::optional` `Result<T>` delivers the single largest real-world speedup across `git status`, `cmake`, and `fio` on stock Ubuntu 24.04 (Linux 6.8) with zero experimental kernel dependencies.
- **Local-NVMe Passthrough (`PERF-002`)**: Real `FUSE_DEV_IOC_BACKING_OPEN` (`FOPEN_PASSTHROUGH`) eliminates 100% of userspace FUSE data copies for cached immutable extents on Linux `>= 6.9` / `libfuse >= 3.17`, while transparently degrading to cached multi-threaded reads on Linux 6.8.
- **Storage & Codec Efficiency (`HA-002`, `PERF-004`)**: Caching open `SegmentReader` FDs drops `RestartStore::read()` from `2*records` (~32,000) `pread`s to `<= 2 pread`s; removing `SegmentWriter::seal()` read-back cuts write I/O in half; computing parity-only `m` rows with cached ISA-L tables + zero-GF healthy `decode()` + hardware CRC32C/SIMD BLAKE3 eliminates ~10x–200x CPU bottlenecks; single-pass coldification eliminates 7x read/EC amplification on `4+2`.

### 3.2 Security: Real Cryptography & Fail-Closed Boundaries
- **Zero Tolerance for Boolean Auth**: Replacing `HandshakeEvidence` and `chain_verified` booleans with real OpenSSL 3 `SSL_CTX` (`TLS1_3_VERSION`, `SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT`, `X509_STORE_CTX`) and private passkey-gated `Server::dispatch` makes unauthenticated RPC structurally unrepresentable at compile time.
- **Blast-Radius Reduction via Asymmetric Ed25519**: Replacing shared symmetric HMAC verifier keys with Ed25519 ensures compromising a single storage node yields zero ability to forge capability tokens, receipts, backup roots, or upgrade packages.
- **Stop-Bleeding Wave 0**: Removing `mount.cc:898` (`::system()` root command injection + xfstests log forging), env `fdatasync` bypasses, `HFS_HFSD`/`execlp` hijacks, client-clock PSK expiry, and FUSE `uid=0` fail-open lands before any feature work.

### 3.3 High Availability: Networked Raft, Crash-Safe WALs & Honest DR
- **Unified `hfs_wal` (`PLT-002`)**: Extracting one rigorously tested crash-safe WAL/checkpoint/superblock engine prevents repeating the same 4 fatal bugs (torn EOF header brick, missing parent-dir `fsync`, missing `flock`, PID-only `O_EXCL` collision) across `raft`, `store/index`, `locator`, and `snapshot`.
- **Cleaner & Repair Invariants (`HA-004`)**: Ordering `forget_segment` before source retirement eliminates the `CutPoint::source_retired` restart brick; validating `target_node` against ALL surviving shards in `task.expected.shards` prevents silent redundancy collapse on `REP3` / `2+2`; removing idle-cluster throttle lockout ensures degraded stripes actually heal when foreground load drops.
- **DR Restore Reality (`HA-006`)**: Real site loss destroys the source cluster and often occurs after missed backups; removing the live `Cluster& source` parameter, persisting verified payload bytes to disk, rotating cluster UUID/CA/fencing keys, and replacing hard `rpo_exceeded` refusal with telemetry + operator acknowledgement turns DR from a mock into a lifesaving tool.

### 3.4 First-Class File Version Control (`VER-001..007`)
- **Why Dual-Key (`data_generation` + `BLAKE3 VersionId`) Beats Replacing `data_generation`**: FUSE `InodeCache::remember()` (`src/client/core/core.cc:84-89`) and `MvccNamespace` enforce monotonic `data_generation` to fence stale kernel caches. Making rollback append a new immutable `VersionRecord` with `data_generation + 1`, `parent = old_head`, `origin = target`, `manifest_root = target.manifest_root` preserves cache monotonicity, copies zero data bytes, and keeps the rolled-back state inspectable.
- **Why `HFMB` v2 (`child.generation <= block.generation`) Is Essential**: Without relaxing `manifest.cc:145,568`, every 4 KiB write or COW fork copies the entire Merkle tree (`O(N)`). With `child.generation <= block.generation`, writes rewrite `O(log N)` nodes and `diff_manifests` skips identical BLAKE3 subtrees in `O(1)`.
- **Anti-Resurrection Proof-Gated GC (`HFSGCP` v2)**: Executing rollback/fork source-liveness validation and version-prune tombstoning inside the same metadata Raft state machine makes resurrecting a tombstoned extent mathematically impossible while `file_versions` `ReferenceFence` prevents silent deletion of retained versions.
- **Zero-Footprint POSIX Ergonomics**: Exposing `.hfs/versions/<file>/...` and `.hfs/snapshots/<snap>/...` via hidden lookup-only virtual paths (invisible to ordinary `readdir()`) + `user.hfs.version.*` virtual xattrs + `FICLONE`/`copy_file_range` makes existing Linux tools (`cat`, `diff`, `cp --reflink=auto`, Python `os.copy_file_range`) work seamlessly without breaking `find`/`tar`/`git`.

---

## 4. Optimization Round Log (Appended Per Round)

- **Round 0 (Baseline Freeze)**: Verified 54 forensic findings (208 `path:line` anchors against `121aced`); baseline Rust 72/72 & Python `test_hfs_plan` 23/23 green; `well-v1` score = `0.0000` (`veto_rejected`).
- **Round 1 (Initial Three-Tier Stack Synthesis)**: Built full 6-blueprint stack (`top`, `plt`, `ha`, `perf`, `sec`, `ver`, 36 empirical-budgeted items, 100% 54/54 finding coverage, 100% 32/32 `src/*` module `keep`/`rebuild` classification) + synchronized `*_Gantt.md` + `stack_ir.json`. Pending Round 1 oracle, NGP-Boost update, and `well-v1` scoring.
