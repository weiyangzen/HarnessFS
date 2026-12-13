# HarnessFS v2 Security, Real Cryptography & Supply-Chain Hardening Blueprint

```yaml
blueprint_id: sec
role: leaf
same_name_gantt: 04_Security_Hardening_Gantt.md
stable_id_pattern: "^SEC-\\d{3}$"
```

> Leaf blueprint owning real OpenSSL 3 mutual TLS 1.3 RPC transport (no 0-RTT/tickets), hardened concurrent join bootstrap, real X.509 CA + emergency compromise rotation, asymmetric Ed25519 capability tokens + bounded replay/clock-skew ledger, live POSIX/ACL/supplementary-group/SUID enforcement, device-FD TOCTOU elimination, privilege-split hardened Debian packaging/systemd/udev/SBOM, and release seccomp/ELF supply-chain security.
> Strictly disjoint from sibling leaves (`ha`, `perf`, `ver`); consumes cross-domain capabilities exclusively via `plt#PLT-011` dependency-inversion ports (`0` sibling leaf links).

## Goal

Replace every simulated/boolean-only security control (`rpc::tls`, `security::ca`, `SafetyProof`), eliminate every privilege-escalation/bypass/DoS/key-compromise vector, separate server vs mount Linux privileges cleanly, and ship cryptographically verifiable transport, authorization, packaging, and release provenance.

## Checklist

- [ ] [SEC-001] Wave 0 Security Triage: Real Security Contacts, Scrub Leaked LAN/MAC/Sudo Evidence & Bootstrap Advisory Fence
  - layer: L0
  - depends_on: [plt#PLT-000, plt#PLT-001, plt#PLT-003, plt#PLT-011]
  - owned_paths: SECURITY.md, provenance/, Artifacts/evidence/community-deployment/, verify/gates/SEC-001.sh
  - oracle: verify/gates/SEC-001.sh
  - tier: T0
  - budget: loc<1800
  - est_loc: 900
  - estimate_basis: SECURITY.md (13 lines) + provenance/ (44 lines) + sanitized community-deployment evidence audit & secret/PII leak gate script (~900 non-blank LOC)
  - canon: [HFS-V01, HFS-SPEC, B3-V33]
  - capability: [locked-cpp-rust-build, crypto-primitives, format-schema-v2, platform-di-ports]
  - resolves: [AUD-BUILD-01, AUD-BUILD-03, AUD-SEC-03]
  - deliverables: Replace RFC 2606 `.invalid` placeholder security contacts and builder URIs in `SECURITY.md` and `provenance/` with real monitored disclosure endpoints and SLSA v1 builder URIs; scrub private LAN IPs (`192.168.50.*`), MAC addresses (`58:47:ca:*`), MikroTik DHCP/ARP tables, username `sansha`, and `[sudo] password` transcripts from `Artifacts/evidence/community-deployment/` while labeling historical NFSv4.2+`mdadm` captures accurately as non-HarnessFS diagnostics; install CI secret/PII/placeholder-domain scanner.
  - verification: CI regex scanner asserts `0` `.invalid` domains, `0` private LAN/MAC/sudo leaks, and `0` `/home/sansha/` references across tracked repository files.

- [ ] [SEC-002] Real OpenSSL 3 Mutual TLS 1.3 Socket Transport (Cipher Pinning, No 0-RTT/Tickets), Private Passkey `Server::dispatch` & Control/Bulk Overload Isolation
  - layer: L2
  - depends_on: [SEC-001, plt#PLT-000, plt#PLT-001, plt#PLT-003, plt#PLT-006, plt#PLT-011]
  - owned_paths: src/rpc/, include/harnessfs/rpc/, tests/cpp/rpc/, verify/gates/SEC-002.sh
  - oracle: verify/gates/SEC-002.sh
  - tier: T1
  - budget: loc<4200
  - est_loc: 2800
  - estimate_basis: src/rpc+inc (1921 nloc) rewritten with official <openssl/ssl.h> mTLS 1.3 TCP sockets, cipher pinning, no-0-RTT/no-ticket, passkey Server::dispatch & PLT-011 RpcTransportPort/BoundedQueueBudget (~2800 changed LOC)
  - canon: [EXT-TLS13, HFS-SPEC, EXT-POSIX]
  - capability: [crypto-primitives, format-schema-v2, cluster-core-types, platform-di-ports]
  - resolves: [AUD-SEC-02, AUD-SEC-12, AUD-ARCH-01]
  - deliverables: Implement `RpcTransportPort` & `RpcServerGatePort` (`PLT-011`) backed by real OpenSSL 3 (`<openssl/ssl.h>`, zero hand-typed `SSL_CTX_ctrl` integers) TCP/TLS 1.3 sockets: pin `TLS1_3_VERSION`, pin ciphers `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256`, disable replayable early data (`SSL_CTX_set_max_early_data(ctx, 0)`) and stateless resumption tickets (`SSL_OP_NO_TICKET`) so reconnects always re-verify CA/CRL; enforce `SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT` + ALPN `harnessfs-rpc/M.m` binding; make `service::Server::dispatch` inaccessible except via a private passkey minted exclusively by authenticated TLS 1.3 sessions; separate control vs bulk credit pools via `BoundedQueueBudget`/`MemoryBudget` (`PLT-011`) returning `ServiceErrc::overloaded` before allocating payload buffers; support immediate socket teardown on emergency CA/serial revocation.
  - verification: Plaintext TCP, TLS 1.2, 0-RTT early data, session-ticket replay after revocation, untrusted/expired cert, and MITM CRC-recomputed byte flip all rejected at TLS record layer; compile-time negative test confirms `Server::dispatch` cannot be invoked without private TLS passkey; bulk flood cannot starve control-plane heartbeats.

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
  - deliverables: Rewrite `HFS-C-0039` join bootstrap decoupling all direct `control`/`one_host`/`raft_membership` links onto `PLT-011` ports (`RaftLogPort`, `ClusterControlClient`): enforce server wall clock for token expiry (NEVER trusting client wire `now_unix_seconds`); derive TLS-PSK via HKDF-SHA-256 from a distinct key rather than persisted verification hash (eliminating pass-the-hash); reject consumed or expired tokens inside `server_psk` before completing handshake; handle connections concurrently in a bounded worker pool with strict 3s handshake deadline (eliminating single-thread 10s blocking DoS); delete pre-`main()` `EndpointDaemon` static constructor and `cmake_language(DEFER)` injection (start listener explicitly in `PLT-008` `--server` mode only); compute real `SafetyProof` from verified cluster state (zero hardcoded `true`s); roll back failed joins atomically; fail closed on `--plan` network errors; read secrets via `--token-file` / stdin fd (never CLI `argv`).
  - verification: Expired token with client `now_unix_seconds=1` rejected with `token_expired`; consumed token fails during `SSL_accept`; silent stalled TCP client does not block concurrent valid join (`< 1s`); `hfsd --help` with `HFS_BOOTSTRAP_LISTEN` opens `0` sockets; `/proc/<pid>/cmdline` never exposes join secret; failed remote format leaves `0` orphan membership receipts.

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
  - deliverables: Decouple `src/security/ca/` from leaf `raft_core` onto `RaftLogPort` (`PLT-011`); replace boolean `chain_verified` in `ca.cc` with real OpenSSL `X509_STORE_CTX` signature and trust-chain verification against Raft-replicated CA public-key fingerprints; preserve full 32-byte CA fingerprint, serial number, EKU (`client_auth`/`server_auth`), and CRL/revocation list when projecting `TrustSnapshot` into `rpc::tls::AuthenticationPolicy` (fixing `ca.cc:355-371` fingerprint drop); implement **`rotate-ca --emergency`** (overriding `rotation_in_progress` lock at `ca.cc:156`, immediately retiring compromised CA generation and invoking `RpcServerGatePort::close_connections_for_issuer()` to terminate active sockets authenticated by compromised CA/serial).
  - verification: Rogue-CA-signed DER X.509 cert reusing active `issuer_generation` fails with `untrusted_issuer`; wrong EKU or revoked serial rejected; `rotate-ca --emergency` mid-rotation drops compromised active TLS connections within `< 500 ms`.

- [ ] [SEC-004] Asymmetric Ed25519 Capability Tokens, Bounded Replay/Clock-Skew Ledger, Raft-Bound `CommitProof` & Strict-Term Session Fencing
  - layer: L2
  - depends_on: [SEC-002, SEC-003, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-011]
  - owned_paths: src/capability/, include/harnessfs/capability/, src/session/, include/harnessfs/session/, tests/cpp/capability/, tests/cpp/session/, verify/gates/SEC-004.sh
  - oracle: verify/gates/SEC-004.sh
  - tier: T0
  - budget: loc<4600
  - est_loc: 3400
  - estimate_basis: src/capability+inc (1287 nloc) + src/session+inc (804 nloc) + Ed25519 CapabilityVerifierPort, bounded clock-skew/replay ledger, emergency revoke_issuer & fencing tests (~3400 non-blank LOC)
  - canon: [EXT-ED25519, EXT-RAFT, HFS-SPEC]
  - capability: [crypto-primitives, durable-wal-engine, format-schema-v2, platform-di-ports]
  - resolves: [AUD-SEC-08]
  - deliverables: Implement `CapabilityVerifierPort` & `ReceiptSignerPort` (`PLT-011`); replace shared symmetric HMAC `SigningKey` on verifiers with asymmetric Ed25519 (`hfs_crypto`: leaders hold private key, storage verifiers hold public keys only); enforce capability TTL defaults (`<= 60s`, hard max `300s`), `max_clock_skew_seconds = 5s`, and a **time-bucketed bounded `spent_token_id` replay ledger** (retaining entries strictly until `expires_at + max_clock_skew_seconds` and failing closed with `overloaded` if memory cap is reached); implement Raft-replicated emergency `revoke_issuer(issuer_id)` + cluster epoch fence; bind `authorization::Gate::authorize()` directly to live `session::StateMachine` & server clock; authenticate `fencing::Authority` `CommitProof` via `QuorumProverPort` (`PLT-011`); generate `session::fencing_epoch` from CSPRNG; check session liveness, fencing, and term monotonicity BEFORE idempotency-cache lookup (`session.cc:362-377`); use `CRYPTO_memcmp` + `SecretBuffer` (`OPENSSL_cleanse`).
  - verification: Verifier memory dump holds zero private signing keys; `revoke_issuer` rejects prior tokens immediately; replay ledger rejects duplicate `token_id` across entire validity+skew window and fails closed at cap; tombstoned/fenced session replaying cached `request_id` returns `fenced`/`stale_term`; `-O2` disassembly confirms branch-free constant-time compare.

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

- [ ] [SEC-006] Device-FD TOCTOU Elimination, Bounded `O_NOFOLLOW` Plan IO, Privilege-Split Systemd/udev Packaging, Complete `.deb` Dependencies & Binary SPDX SBOM
  - layer: L4
  - depends_on: [SEC-001, SEC-002, SEC-008, plt#PLT-000, plt#PLT-001, plt#PLT-002, plt#PLT-011]
  - owned_paths: src/plan/, include/harnessfs/plan/, src/topology/, include/harnessfs/topology/, packaging/, sbom/, tests/cpp/plan/, tests/cpp/topology/, tests/package/, verify/gates/SEC-006.sh
  - oracle: verify/gates/SEC-006.sh
  - tier: T1
  - budget: loc<4400
  - est_loc: 3100
  - estimate_basis: src/plan+inc (873 nloc) + src/topology+inc (448 nloc) decoupled onto PLT-011 + packaging/ split systemd units + udev 99-harnessfs-disks.rules + binary SPDX SBOM (~3100 non-blank LOC)
  - canon: [EXT-POSIX, HFS-SPEC]
  - capability: [locked-cpp-rust-build, crypto-primitives, durable-wal-engine, platform-di-ports]
  - resolves: [AUD-SEC-10, AUD-BUILD-01]
  - deliverables: Decouple `src/topology/device/` from leaf `placement` onto `PlacementResolverPort` (`PLT-011`); open target block devices ONCE with `O_NOFOLLOW | O_CLOEXEC`, validate `S_ISBLK` + serial/WWN via `fstat(fd)`, probe offsets `0`, `1 MiB`, and `129 MiB` for `HFS1HOSTSNAP0001` (preventing silent `v0.1` wipe!), and pass open `fd` to formatting; add `O_NOFOLLOW | O_CLOEXEC`, `0600` CSPRNG temps, and bounded `read_all()` limits in `src/plan/operation_plan.cc`; split systemd packaging into:
    - `/usr/lib/systemd/system/harnessfs.service` (storage/Raft server: `Type=notify`, dedicated non-root `User=harnessfs`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, `CapabilityBoundingSet=`, `LimitNOFILE=65536`, `CPUAffinity` guidance + `packaging/udev/99-harnessfs-disks.rules` scoping ACLs strictly to HarnessFS-UUID block devices — never blanket `SupplementaryGroups=disk`);
    - `/usr/lib/systemd/system/harnessfs-mount@.service` (FUSE mount unit: `Type=notify`, minimal `CAP_SYS_ADMIN` dropped immediately post-mount or retained only for explicit `--enable-passthrough`, `LimitNOFILE=65536`, explicit `--allow-other`/`--allowed-uid-range`/`--root-squash` flags);
    add `fuse3, libfuse3-3, libisal2, libssl3t64 | libssl3, librocksdb*` + `postinst`/`prerm`/`postrm` maintainer scripts to `packaging/CMakeLists.txt`; replace 22-line `NOASSERTION` stub `packaging/sbom.spdx.json` with build-time binary SPDX SBOM hashing actual compiled `/usr/bin/hfs` & `/usr/bin/hfsd` ELFs.
  - verification: Clean Ubuntu 24.04 container installs `.deb` cleanly without dependency errors; `harnessfs.service` runs as non-root `harnessfs` with `systemd-analyze security` exposure `< 3.0` and `LimitNOFILE=65536`; symlink at plan catalog fails `ELOOP`; SBOM SHA-256 matches installed ELF binaries with `0` `NOASSERTION` fields.

- [ ] [SEC-007] Release Supply-Chain, Seccomp `AUDIT_ARCH`, ELF Normalizer & Full Adversarial Security Matrix Gate
  - layer: L5
  - depends_on: [SEC-002, SEC-003, SEC-004, SEC-005, SEC-006, SEC-008, plt#PLT-005]
  - owned_paths: tools/release/, tests/release/security_gate/, verify/gates/SEC-007.sh
  - oracle: verify/gates/SEC-007.sh
  - tier: T1
  - budget: loc<4200
  - est_loc: 3100
  - estimate_basis: tools/release/ (3034 nloc) targeted hardening of reproduce/normalizer/correspondence/sbom + removal of reproduce DEFER + full adversarial security gate (~3100 changed LOC)
  - canon: [HFS-SPEC, HFS-CBP, EXT-ED25519]
  - capability: [cluster-test-harness, crypto-primitives]
  - resolves: [AUD-SEC-11, AUD-VERIF-03]
  - deliverables: Fix `tools/release/reproduce/src/lib.rs:500-538` seccomp BPF to validate `seccomp_data.arch == AUDIT_ARCH_*` at instruction 0 (blocking 32-bit/x32 syscall bypass), also block `io_uring_setup`/`sendmsg`/`recvmsg`, and pre-build the BPF buffer BEFORE `fork()` so `pre_exec` performs zero heap allocations; remove `tools/release/reproduce/hfs-module.cmake:44` legacy `DEFER`; fix `tools/release/reproduce/normalizer.cc:110-126` to reject any stripped section whose `[sh_offset, sh_offset+sh_size)` overlaps any `SHF_ALLOC` section or `PT_LOAD` segment; inspect `.deb` archive members for traversal/symlink escapes BEFORE `dpkg-deb --extract` in `tools/release/correspondence/src/lib.rs` with `O_CREAT|O_EXCL` CSPRNG temps; replace relative `"openssl"` PATH/substring checks with native OpenSSL EVP verification; run full adversarial security matrix (TLS downgrade/0-RTT/ticket, emergency CA & issuer compromise, token replay, secondary-group/SUID escalation, handle-key rotation, OOM bomb, cgroup overload, seccomp 32-bit escape, ELF overlap).
  - verification: Crafted ELF with `.comment` overlapping `.text` rejected by `normalizer`; BPF disassembly asserts instruction 0 validates `seccomp_data.arch`; all adversarial security tests pass under ASan+UBSan+TSan (`T0`/`T1`).

## Decisions

- DECIDE systemd_privilege_split=separate_server_and_mount_units_plus_udev_uuid_rules because running a single unit with `User=harnessfs` + `NoNewPrivileges=yes` breaks setuid `fusermount3`, `/dev/nvme*` access, and `CAP_SYS_ADMIN` passthrough; splitting server vs mount units plus per-UUID udev ACLs delivers least privilege without breaking mounting or raw disk I/O.
- DECIDE tls13_resumption_policy=disable_0rtt_and_stateless_tickets because 0-RTT early data is replayable across mutating RPCs and stateless session tickets can bypass emergency CA/CRL revocation checks on reconnect.
