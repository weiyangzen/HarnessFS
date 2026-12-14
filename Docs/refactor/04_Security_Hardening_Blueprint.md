# HarnessFS v2 Security, Real Cryptography & Supply-Chain Hardening Blueprint

```yaml
blueprint_id: sec
role: leaf
same_name_gantt: 04_Security_Hardening_Gantt.md
stable_id_pattern: "^SEC-\\d{3}$"
```

> Leaf blueprint owning real OpenSSL 3 mutual TLS 1.3 RPC transport (no 0-RTT/tickets), hardened concurrent join bootstrap, real X.509 CA + emergency compromise rotation, asymmetric Ed25519 capability tokens + bounded replay/clock-skew ledger, live POSIX/ACL/supplementary-group/SUID enforcement, device-FD TOCTOU elimination, privilege-split hardened Debian packaging/systemd/udev/SBOM, and release seccomp/ELF supply-chain security.
> Strictly disjoint from sibling leaves (`ha`, `perf`, `ver`, `git`, `raid`); consumes cross-domain capabilities exclusively via `plt#PLT-011`/`plt#PLT-013` dependency-inversion ports (`0` sibling leaf links).

## Goal

Replace every simulated/boolean-only security control (`rpc::tls`, `security::ca`, `SafetyProof`), eliminate every privilege-escalation/bypass/DoS/key-compromise vector, separate server vs mount Linux privileges cleanly, and ship cryptographically verifiable transport, authorization, packaging, and release provenance.

## Checklist

- [ ] [SEC-001] Wave 0 Security Triage: Real Security Contacts, In-Place Scrub of Leaked LAN/MAC/Sudo Evidence & Active-Path Leak Gate
  - layer: L0
  - depends_on: [plt#PLT-000, plt#PLT-010]
  - owned_paths: SECURITY.md, provenance/, Artifacts/evidence/community-deployment/, verify/gates/SEC-001.sh
  - oracle: verify/gates/SEC-001.sh
  - tier: T0
  - budget: loc<2400
  - est_loc: 1650
  - estimate_basis: SECURITY.md (13 lines) + provenance/ (44 lines) + targeted in-place line redaction (never bulk file deletion) across Artifacts/evidence/community-deployment/ + active-path secret/PII/placeholder-domain scanner honoring PLT-010 inert archive manifest (~1650 changed LOC)
  - canon: [HFS-V01, HFS-SPEC, B3-V33]
  - capability: [locked-cpp-rust-build]
  - resolves: [AUD-BUILD-01, AUD-BUILD-03, AUD-SEC-03]
  - deliverables: Strictly Wave-0 stop-bleeding (`L0` depending only on `PLT-000` + `PLT-010` inert-archive manifest): replace RFC 2606 `.invalid` placeholder security contacts and builder URIs in `SECURITY.md` and `provenance/` with real monitored disclosure endpoints and SLSA v1 builder URIs; perform targeted **in-place line redaction only** (never bulk file deletion) to scrub private LAN IPs (`192.168.50.*`), MAC addresses (`58:47:ca:*`), MikroTik DHCP/ARP tables, username `sansha`, and `[sudo] password` transcripts from `Artifacts/evidence/community-deployment/` while labeling historical NFSv4.2+`mdadm` captures accurately as non-HarnessFS diagnostics; install CI secret/PII/placeholder-domain scanner scoped cleanly to active repository paths (`src/`, `include/`, `tools/` minus exact `Docs/refactor/archive/inert_archive_manifest.json` historical files — **strictly verifying each archived file's immutable SHA-256 blob hash and disabled executable `__main__` dispatch BEFORE honoring exclusion**, `V21-GRILL-R3-C41`!), ratcheting `packaging/` `.invalid` placeholders to `SEC-009` (`L4`).
  - verification: CI regex scanner asserts `0` `.invalid` domains, `0` private LAN/MAC/sudo leaks, and `0` `/home/sansha/` references across all active paths (honoring `PLT-010` exact archival manifest; `packaging/` verified at `SEC-009`).

- [ ] [SEC-002] Real OpenSSL 3 Mutual TLS 1.3 Socket Transport (Cipher Pinning, Zero-Ticket/Zero-Cache Resumption Disabled), Private Passkey `Server::dispatch` & Control/Bulk Overload Isolation
  - layer: L2
  - depends_on: [SEC-001, plt#PLT-000, plt#PLT-001, plt#PLT-003, plt#PLT-006, plt#PLT-011]
  - owned_paths: src/rpc/, include/harnessfs/rpc/, tests/cpp/rpc/, verify/gates/SEC-002.sh
  - oracle: verify/gates/SEC-002.sh
  - tier: T1
  - budget: loc<4200
  - est_loc: 2800
  - estimate_basis: src/rpc+inc (1921 nloc) rewritten with official <openssl/ssl.h> mTLS 1.3 TCP sockets, cipher pinning, zero-ticket/zero-cache TLS 1.3 resumption disable, passkey Server::dispatch & PLT-011 RpcTransportPort/MetricsAndBudgetPort (~2800 changed LOC)
  - canon: [EXT-TLS13, HFS-SPEC, EXT-POSIX]
  - capability: [crypto-primitives, format-schema-v2, cluster-core-types, platform-di-ports]
  - resolves: [AUD-SEC-02, AUD-SEC-12, AUD-ARCH-01]
  - deliverables: Implement `RpcTransportPort` (`PLT-011`, `specs/wire_and_ports_v2.md` §5: internal mTLS 1.3 client/server + passkey dispatch + emergency issuer-socket close) backed by real OpenSSL 3 (`<openssl/ssl.h>`, zero hand-typed `SSL_CTX_ctrl` integers) TCP/TLS 1.3 sockets: pin `TLS1_3_VERSION`, pin ciphers `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256`, **genuinely disable BOTH stateless and stateful TLS 1.3 resumption** (`SSL_CTX_set_max_early_data(ctx, 0)`, **`SSL_CTX_set_num_tickets(ctx, 0)`**, **`SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF)`**, AND `SSL_OP_NO_TICKET` per OpenSSL 3 docs `V21-GRILL-R2-88`) so every reconnect performs full fresh X.509 CA/CRL verification; enforce `SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT` + ALPN `harnessfs-rpc/M.m`; gate `service::Server::dispatch` behind a private passkey minted exclusively by authenticated TLS 1.3 sessions; separate control vs bulk credit pools via `MetricsAndBudgetPort` returning `ServiceErrc::overloaded` before allocation; support immediate socket teardown on emergency CA/serial revocation.
  - verification: Plaintext TCP, TLS 1.2, 0-RTT early data, BOTH stateful and stateless session-ticket reconnects post-revocation, untrusted/expired cert, and MITM byte flip all rejected at TLS record layer; compile-time negative test confirms `Server::dispatch` requires private TLS passkey; bulk flood cannot starve control-plane heartbeats.

- [ ] [SEC-008] Hardened Concurrent Join Bootstrap (Server-Clock Expiry, HKDF PSK, Bounded Worker Pool, `--token-file` & Removal of Pre-`main()` Static Listener)
  - layer: L2
  - depends_on: [SEC-002, plt#PLT-001, plt#PLT-003, plt#PLT-011]
  - owned_paths: src/control/extensions/HFS-C-0039/, src/cli/extensions/HFS-C-0039/, tests/cpp/bootstrap/, verify/gates/SEC-008.sh
  - oracle: verify/gates/SEC-008.sh
  - tier: T1
  - budget: loc<3500
  - est_loc: 2100
  - estimate_basis: HFS-C-0039 bootstrap/endpoint/join (1100 nloc) consolidated & rewritten with server-clock expiry, HKDF PSK, concurrent worker pool & PLT-011 Raft/storage ports (~2100 changed LOC)
  - canon: [EXT-TLS13, HFS-SPEC, EXT-POSIX]
  - capability: [crypto-primitives, format-schema-v2, platform-di-ports]
  - resolves: [AUD-SEC-03, AUD-SEC-10, AUD-ARCH-03, AUD-ARCH-06]
  - deliverables: Rewrite `HFS-C-0039` join bootstrap decoupling all direct `control`/`one_host`/`raft_membership` links onto `PLT-011` ports (`RaftLogPort`, `ClusterControlClient`): enforce server wall clock for token expiry (NEVER trusting client wire `now_unix_seconds`); derive TLS-PSK via HKDF-SHA-256 from a distinct key rather than persisted verification hash (eliminating pass-the-hash); reject consumed or expired tokens inside `server_psk` before completing handshake; support **migration-scoped non-voter enrollment grants** (`migration_id`, `roster_generation`, `node_incarnation`, atomic invalidation on node replacement, `V21-GRILL-R3-C32`); handle connections concurrently in a bounded worker pool with strict 3s handshake deadline (eliminating single-thread 10s blocking DoS); delete pre-`main()` `EndpointDaemon` static constructor and `cmake_language(DEFER)` injection (start listener explicitly in `PLT-008` `--server` mode only); compute real `SafetyProof` from verified cluster state (zero hardcoded `true`s); roll back failed joins atomically; fail closed on `--plan` network errors; read secrets via `--token-file` / stdin fd (never CLI `argv`).
  - verification: Standalone bootstrap contract executable (`tests/cpp/bootstrap/`, pre-`PLT-008` `V21-GRILL-R3-02/C02`; live `hfsd --help` certified post-`PLT-008` in `PLT-008`/`SEC-007`): verifies deletion of `bootstrap_endpoint_daemon.cc` and `cmake_language(DEFER)` from `HFS-C-0039`, `0` sockets opened on constructor/init with `HFS_BOOTSTRAP_LISTEN` set, expired token with client `now_unix_seconds=1` rejected with `token_expired`, consumed or replaced migration token fails during `SSL_accept`, silent stalled TCP client does not block concurrent valid join (`< 1s`), `/proc/<pid>/cmdline` never exposes join secret, and failed remote format leaves `0` orphan membership receipts.

- [ ] [SEC-003] Real OpenSSL X.509 CA Certificate Chain, Fingerprint, EKU, CRL Verifier & Emergency Compromise Rotation
  - layer: L2
  - depends_on: [SEC-002, plt#PLT-001, plt#PLT-003, plt#PLT-011]
  - owned_paths: src/security/, include/harnessfs/security/, tests/cpp/security/, verify/gates/SEC-003.sh
  - oracle: verify/gates/SEC-003.sh
  - tier: T0
  - budget: loc<3600
  - est_loc: 2400
  - estimate_basis: src/security+inc (865 nloc) decoupled onto PLT-011 RaftLogPort + real OpenSSL X509_STORE_CTX, fingerprint pinning, EKU/CRL & emergency rotate-ca runbook (~2400 non-blank LOC)
  - canon: [EXT-TLS13, HFS-SPEC]
  - capability: [crypto-primitives, format-schema-v2, platform-di-ports]
  - resolves: [AUD-SEC-02]
  - deliverables: Decouple `src/security/ca/` from leaf `raft_core` onto `RaftLogPort` (`PLT-011`); replace boolean `chain_verified` in `ca.cc` with real OpenSSL `X509_STORE_CTX` signature and trust-chain verification against Raft-replicated CA public-key fingerprints persisted in RocksDB `cf_cluster_security`; preserve full 32-byte CA fingerprint, serial number, EKU (`client_auth`/`server_auth`), and CRL/revocation list when projecting `TrustSnapshot` into `rpc::tls::AuthenticationPolicy` (fixing `ca.cc:355-371` fingerprint drop); implement **`rotate-ca --emergency`** (overriding `rotation_in_progress` lock at `ca.cc:156`, immediately retiring compromised CA generation via `HFSC` `rotate_ca` and invoking `RpcTransportPort::close_connections_for_issuer()` to terminate active sockets authenticated by compromised CA/serial).
  - verification: Rogue-CA-signed DER X.509 cert reusing active `issuer_generation` fails with `untrusted_issuer`; wrong EKU or revoked serial rejected; `rotate-ca --emergency` mid-rotation drops compromised active TLS connections within `< 500 ms`.

- [ ] [SEC-004] Asymmetric Ed25519 Capability Tokens, Bounded Replay/Clock-Skew Ledger, Raft-Bound `CommitProof` & Strict-Term Session Fencing
  - layer: L2
  - depends_on: [SEC-002, SEC-003, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-011]
  - owned_paths: src/capability/, include/harnessfs/capability/, src/session/, include/harnessfs/session/, tests/cpp/capability/, tests/cpp/session/, verify/gates/SEC-004.sh
  - oracle: verify/gates/SEC-004.sh
  - tier: T0
  - budget: loc<4600
  - est_loc: 3400
  - estimate_basis: src/capability+inc (1287 nloc) + src/session+inc (804 nloc) + Ed25519 CapabilityAuthPort, bounded clock-skew/replay ledger, emergency revoke_issuer & fencing tests (~3400 non-blank LOC)
  - canon: [EXT-ED25519, EXT-RAFT, HFS-SPEC]
  - capability: [crypto-primitives, durable-wal-engine, format-schema-v2, platform-di-ports]
  - resolves: [AUD-SEC-08]
  - deliverables: Implement `CapabilityAuthPort` (`PLT-011`, `specs/wire_and_ports_v2.md` §5: Ed25519 capability verify + `HFSR` v2 `DurableReceipt` sign/verify + session fence); replace shared symmetric HMAC `SigningKey` on verifiers with asymmetric Ed25519 (`hfs_crypto`: leaders hold private key, storage verifiers hold public keys only); enforce capability TTL defaults (`<= 60s`, hard max `300s`), `max_clock_skew_seconds = 5s`, and a **time-bucketed bounded `spent_token_id` replay ledger** (retaining entries strictly until `expires_at + max_clock_skew_seconds` and failing closed with `overloaded` if memory cap is reached); implement Raft-replicated emergency `revoke_issuer(issuer_id)` (`HFSC` `revoke_issuer`, `cf_cluster_security`) + cluster epoch fence; bind `authorization::Gate::authorize()` directly to live `session::StateMachine` & server clock; authenticate `fencing::Authority` `CommitProof` via `RaftLogPort::QuorumProver` (`PLT-011`); generate `session::fencing_epoch` from CSPRNG; check session liveness, fencing, and term monotonicity BEFORE idempotency-cache lookup (`session.cc:362-377`); use `CRYPTO_memcmp` + `SecretBuffer` (`OPENSSL_cleanse`).
  - verification: Storage-verifier memory dump holds **zero capability-issuer private keys** (node-specific Ed25519 receipt-signing key is a strictly distinct key class that cannot issue or sign capabilities, `V21-GRILL-R2-91`); `revoke_issuer` rejects prior tokens immediately; replay ledger rejects duplicate `token_id` across entire validity+skew window and fails closed at cap; tombstoned/fenced session replaying cached `request_id` returns `fenced`/`stale_term`; `-O2` disassembly confirms branch-free constant-time compare.

- [ ] [SEC-005] Production POSIX Permission, Supplementary-Group, ACL, SUID/SGID & Xattr Quota Security Engine (Wired Live into FUSE)
  - layer: L2
  - depends_on: [plt#PLT-001, plt#PLT-006, plt#PLT-011]
  - owned_paths: src/client/security/, include/harnessfs/client/security/, tests/cpp/client/security/, verify/gates/SEC-005.sh
  - oracle: verify/gates/SEC-005.sh
  - tier: T0
  - budget: loc<3500
  - est_loc: 2300
  - estimate_basis: src/client/security + inc (690+190 nloc) decoupled from client_core via PLT-006 PosixAuthEnforcer + supplementary-group/ACL/SUID/xattr-quota adversarial suite (~2300 non-blank LOC)
  - canon: [EXT-POSIX, HFS-SPEC]
  - capability: [cluster-core-types, platform-di-ports]
  - resolves: [AUD-SEC-04, AUD-SEC-09]
  - deliverables: Decouple `src/client/security/` from leaf `client_core`/`client_namespace_ops` by implementing `PosixAuthEnforcer` (`PLT-006`) over full `CallerIdentity{uid, gid, supplementary_groups}` populated via `fuse_req_getgroups()`; enforce POSIX mode bits, secondary groups, and validated `system.posix_acl_*` on live FUSE `open`, `access`, `setattr`, `create`, `unlink`, `rmdir`, `rename`, `link`, `*xattr`, and `*acl`; fix `create()` SGID privilege escalation (`security.cc:473-490`) clearing `S_ISGID` when `uid != 0 && !is_member(caller, gid)` (checking primary + supplementary groups!) and clearing SUID/SGID on non-root `chown` and data writes; enforce xattr quota over `name.size() + value.size()` AND strict max count (`<= 1024`, matching decode limit); reject `AclType::access` on symlinks (`EOPNOTSUPP`).
  - verification: Multi-UID + supplementary-group test suite: UID 1001 denied `chmod`/`chown`/`unlink`/`open` on UID 1000 `0600` file (`EACCES`/`EPERM`); UID 1001 in supplementary group `G` succeeds on `0640` group-`G` file; non-member creating `02755` in `02777` dir receives cleared `S_ISGID`; 1,025th or zero-value xattr flood fails `ENOSPC` without corrupting remount; symlink access ACL fails `EOPNOTSUPP`.

- [ ] [SEC-006] Device-FD TOCTOU Elimination, `v0.1` Disk Signature Guard & Bounded `O_NOFOLLOW` Plan IO
  - layer: L2
  - depends_on: [SEC-001, plt#PLT-000, plt#PLT-001, plt#PLT-002, plt#PLT-011]
  - owned_paths: src/plan/, include/harnessfs/plan/, src/topology/, include/harnessfs/topology/, tests/cpp/plan/, tests/cpp/topology/, verify/gates/SEC-006.sh
  - oracle: verify/gates/SEC-006.sh
  - tier: T0
  - budget: loc<2800
  - est_loc: 1800
  - estimate_basis: src/plan+inc (873 nloc) + src/topology+inc (448 nloc) decoupled onto PLT-011 PlacementResolverPort + open-once O_NOFOLLOW fd validation, 1 MiB/129 MiB HFS1HOSTSNAP0001 probe & bounded plan IO (~1800 non-blank LOC)
  - canon: [EXT-POSIX, HFS-SPEC]
  - capability: [locked-cpp-rust-build, crypto-primitives, durable-wal-engine, platform-di-ports]
  - resolves: [AUD-SEC-10]
  - deliverables: Decouple `src/topology/device/` from leaf `placement` onto `PlacementResolverPort` (`PLT-011`, Wave-2 L2 so `PLT-008` server uses safe device probing); open target block devices ONCE with `O_NOFOLLOW | O_CLOEXEC`, validate `S_ISBLK` + serial/WWN via `fstat(fd)`, probe offsets `0`, `1 MiB`, and `129 MiB` for `HFS1HOSTSNAP0001` (preventing silent `v0.1` wipe!), and pass open `fd` to formatting; add `O_NOFOLLOW | O_CLOEXEC`, `0600` CSPRNG temps, and bounded `read_all()` limits in `src/plan/operation_plan.cc`.
  - verification: Symlink swap race at device path or plan catalog fails `ELOOP`; golden disk with `HFS1HOSTSNAP0001` at `1 MiB` (zeros at offset `0..4095`) is refused with `legacy_v01_one_host_format_detected`; oversized plan file rejected before full allocation (`T0`).

- [ ] [SEC-009] Privilege-Split Hardened Systemd/udev Packaging, Valid Debian Dependencies & Build-Generated Binary SPDX SBOM
  - layer: L4
  - depends_on: [SEC-001, SEC-002, SEC-006, SEC-008, plt#PLT-009, plt#PLT-012]
  - owned_paths: packaging/, sbom/, tests/package/, verify/gates/SEC-009.sh
  - oracle: verify/gates/SEC-009.sh
  - tier: T1
  - budget: loc<2200
  - est_loc: 1450
  - estimate_basis: packaging/ (175 nloc) split systemd units + udev 99-harnessfs-disks.rules + valid Debian Depends + maintainer scripts + build-time binary SPDX SBOM generator retiring static sbom/harnessfs-community.spdx.json (~1450 hand-written LOC)
  - canon: [EXT-POSIX, HFS-SPEC]
  - capability: [locked-cpp-rust-build, hfsd-binary-composition, unified-operator-cli]
  - resolves: [AUD-SEC-10, AUD-BUILD-01]
  - deliverables: Split systemd packaging cleanly after final `PLT-009` (`hfsd`) & `PLT-012` (`hfs`) binaries exist:
    - `/usr/lib/systemd/system/harnessfs.service` (storage/Raft server: `Type=notify`, dedicated non-root `User=harnessfs`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, `CapabilityBoundingSet=`, `LimitNOFILE=65536`, `CPUAffinity` guidance + `packaging/udev/99-harnessfs-disks.rules` scoping ACLs strictly to HarnessFS-UUID block devices — never blanket `SupplementaryGroups=disk`);
    - `/usr/lib/systemd/system/harnessfs-mount@.service` (FUSE mount unit: `Type=notify`, minimal `CAP_SYS_ADMIN` dropped immediately post-mount or retained only for explicit `--enable-passthrough`, `LimitNOFILE=65536`, explicit `--allow-other`/`--allowed-uid-range`/`--root-squash` flags);
    replace invalid `.deb` `Depends` with valid Ubuntu 24.04 package tokens `Depends: libc6, libstdc++6, fuse3, libssl3t64 | libssl3, libisal2, liburing2` (since pinned `libfuse 3.18.2`, `RocksDB`, and `libblake3` are statically linked in `PLT-000`, avoiding illegal wildcard globs and `libfuse3 3.14` conflicts!) + `postinst`/`prerm`/`postrm` maintainer scripts; replace RFC 2606 `.invalid` packaging contacts; replace the 22-line `NOASSERTION` stub `packaging/sbom.spdx.json` and retire the static hand-edited `sbom/harnessfs-community.spdx.json` with a deterministic build-time binary SPDX SBOM generator hashing compiled `/usr/bin/hfs` (`PLT-012`) & `/usr/bin/hfsd` (`PLT-009`) ELFs.
  - verification: Clean Ubuntu 24.04 container installs `.deb` cleanly via `dpkg`/`apt` with zero unresolved dependency errors; `harnessfs.service` runs as non-root `harnessfs` with `systemd-analyze security` exposure `< 3.0` and `LimitNOFILE=65536`; generated SBOM SHA-256 matches installed ELF binaries with `0` `NOASSERTION` and `0` `.invalid` fields.

- [ ] [SEC-007] Release Supply-Chain, Seccomp `AUDIT_ARCH`, ELF Normalizer & Full Adversarial Security Matrix Gate
  - layer: L5
  - depends_on: [SEC-002, SEC-003, SEC-004, SEC-005, SEC-006, SEC-008, SEC-009, plt#PLT-005, plt#PLT-009, plt#PLT-012]
  - owned_paths: tools/release/, tests/release/security_gate/, verify/gates/SEC-007.sh
  - oracle: verify/gates/SEC-007.sh
  - tier: T1
  - budget: loc<4200
  - est_loc: 3100
  - estimate_basis: tools/release/ (3034 nloc) targeted hardening of reproduce/normalizer/correspondence/sbom + removal of reproduce DEFER + full adversarial security gate (~3100 changed LOC)
  - canon: [HFS-SPEC, HFS-CBP, EXT-ED25519]
  - capability: [cluster-test-harness, crypto-primitives, hfsd-binary-composition, unified-operator-cli]
  - resolves: [AUD-SEC-11, AUD-VERIF-03]
  - deliverables: Fix `tools/release/reproduce/src/lib.rs:500-538` seccomp BPF with explicit fail-closed ABI enforcement (`seccomp_data.arch == AUDIT_ARCH_*` AND on x86-64 explicitly rejecting `__X32_SYSCALL_BIT` bit-30 syscalls + allowlist/denylist validation, `V21-GRILL-R2-89`), also block `io_uring_setup`/`sendmsg`/`recvmsg`, and pre-build the BPF buffer BEFORE `fork()` so `pre_exec` performs zero heap allocations; remove `tools/release/reproduce/hfs-module.cmake:44` legacy `DEFER`; fix `tools/release/reproduce/normalizer.cc:110-126` to reject any stripped section whose `[sh_offset, sh_offset+sh_size)` overlaps any `SHF_ALLOC` section or `PT_LOAD` segment; inspect `.deb` archive members for traversal/symlink escapes BEFORE `dpkg-deb --extract` in `tools/release/correspondence/src/lib.rs` with `O_CREAT|O_EXCL` CSPRNG temps; replace relative `"openssl"` PATH/substring checks with native OpenSSL EVP verification; run full adversarial security matrix against live `PLT-009`/`PLT-012` binaries.
  - verification: Crafted ELF with `.comment` overlapping `.text` rejected by `normalizer`; BPF policy tests verify 32-bit `int 0x80` AND x32 bit-30 syscalls both fail closed (`EPERM`/`SIGSYS`); all adversarial security tests pass under ASan+UBSan+TSan (`T0`/`T1`).

- [ ] [SEC-010] Wave-6 Cell/Epoch-Bound Credentials, Strict Key-Role Isolation & `HFWR` v2.2 / `QuorumCertV21` Replay Fencing
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, SEC-003, SEC-004]
  - owned_paths: src/capability/w6/, include/harnessfs/capability/w6/, src/session/w6/, tests/cpp/security/w6/, verify/gates/SEC-010.sh
  - oracle: verify/gates/SEC-010.sh
  - tier: T0
  - budget: loc<4100
  - est_loc: 2750
  - estimate_basis: Wave-6 CapabilityAuthPort subinterface + public factory header for cell/epoch/scope binding, strict 5-way key isolation, HFWR v2.2/QuorumCertV21 verification & replay tests (~2750 non-blank LOC)
  - canon: [HFS-SPEC, EXT-ED25519, EXT-PRODUCT]
  - capability: [crypto-primitives, platform-di-ports, product-raid-topology]
  - deliverables: Extend `CapabilityAuthPort` (`PLT-013`, exposing narrow factory header `include/harnessfs/capability/w6/`) and `cf_cluster_security` to bind every capability token, session fence, CI runner token, `HFWR` v2.2 receipt (`authority_epoch` + `allocation_gen` via `HFPX` `layout_digest`, `V22-GRILL-R2-29`), and Wave-6 scoped `EncodedHandle` (`"HFS-FH-v2.2"` with cross-incarnation monotonic `exposed_generation`, `V22-GRILL-R2-36`) to `(cluster_id, cell_uuid, authority_scope, authority_epoch)`; enforce strict **5-way cryptographic domain separation** (dedicated consensus-voter signing key != capability issuer != node receipt != mTLS != developer/CI keys, `V22-GRILL-R2-27`) and **zero-trust `QuorumCertV21` verification** (independently recomputing old/new quorum thresholds & signer roles from certified voter configs and binding `purpose_tag`, `cluster_uuid`, `cell_uuid`, `authority_scope_id`, `authority_epoch`, `raft_term`, `committed_index`, `V22-GRILL-R2-26/27`); reject cross-cell, cross-layout receipt transplants, stale-epoch, and revoked-signer replays deterministically.
  - verification: Standalone `T0` adversarial suite proves receipt-transplant attempts across `HFPT` transitions, stale-epoch tokens, cross-cell forged credentials, and revoked developer/CI signer keys are rejected (`0` bypasses).

## Decisions

- DECIDE systemd_privilege_split=separate_server_and_mount_units_plus_udev_uuid_rules because running a single unit with `User=harnessfs` + `NoNewPrivileges=yes` breaks setuid `fusermount3`, `/dev/nvme*` access, and `CAP_SYS_ADMIN` passthrough; splitting server vs mount units plus per-UUID udev ACLs delivers least privilege without breaking mounting or raw disk I/O.
- DECIDE tls13_resumption_policy=disable_0rtt_and_stateless_tickets because 0-RTT early data is replayable across mutating RPCs and stateless session tickets can bypass emergency CA/CRL revocation checks on reconnect.
