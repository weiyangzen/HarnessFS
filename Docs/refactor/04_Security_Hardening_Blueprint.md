# HarnessFS v2 Security, Real Cryptography & Supply-Chain Hardening Blueprint

```yaml
blueprint_id: sec
role: leaf
same_name_gantt: 04_Security_Hardening_Gantt.md
stable_id_pattern: "^SEC-\\d{3}$"
```

> Leaf blueprint owning real OpenSSL 3 mutual TLS 1.3 RPC transport, real X.509 CA verification, asymmetric Ed25519 capability tokens & revocation, live POSIX/ACL/SUID enforcement, hardened join bootstrap, device-FD TOCTOU elimination, hardened Debian packaging/systemd/SBOM, and release seccomp/ELF supply-chain security.
> Strictly disjoint from sibling leaves (`ha`, `perf`, `ver`); depends only on `plt#*`.

## Goal

Replace every simulated/boolean-only security control (`rpc::tls`, `security::ca`, `SafetyProof`), eliminate every privilege-escalation/bypass/DoS vector (client-clock PSK expiry, pass-the-hash PSK, `MemorySecurity` SGID priv-esc, xattr quota DoS, device TOCTOU, seccomp `AUDIT_ARCH` bypass, ELF `.text` overlap), and ship cryptographically verifiable transport, authorization, packaging, and release provenance.

## Checklist

- [ ] [SEC-001] Wave 0 Security Triage: Real Security Contacts, Scrub Leaked LAN/MAC/Sudo Evidence & Bootstrap Advisory Fence
  - layer: L0
  - depends_on: [plt#PLT-000, plt#PLT-001, plt#PLT-003]
  - owned_paths: SECURITY.md, provenance/, Artifacts/evidence/community-deployment/, verify/gates/SEC-001.sh
  - oracle: verify/gates/SEC-001.sh
  - tier: T1
  - budget: loc<1800
  - est_loc: 900
  - estimate_basis: SECURITY.md (13 lines) + provenance/ (44 lines) + sanitized community-deployment evidence audit & secret/PII leak gate script (~900 non-blank LOC)
  - canon: [HFS-V01, HFS-SPEC, B3-V33]
  - capability: [locked-cpp-rust-build, crypto-primitives, format-schema-v2]
  - resolves: [AUD-BUILD-01, AUD-BUILD-03, AUD-SEC-03]
  - deliverables: Replace RFC 2606 `.invalid` placeholder security contacts and builder URIs in `SECURITY.md` and `provenance/` with real monitored disclosure endpoints and SLSA v1 builder URIs; scrub private LAN IPs (`192.168.50.*`), MAC addresses (`58:47:ca:*`), MikroTik DHCP/ARP tables, username `sansha`, and `[sudo] password` transcripts from `Artifacts/evidence/community-deployment/` while honestly labeling historical NFSv4.2+`mdadm` diagnostic captures as non-HarnessFS diagnostics; install CI secret/PII/placeholder-domain scanner.
  - verification: CI regex scanner asserts `0` `.invalid` domains, `0` private LAN/MAC/sudo prompt leaks, and `0` `/home/sansha/` references across tracked repository files.

- [ ] [SEC-002] Real OpenSSL 3 Mutual TLS 1.3 Socket Transport, Private Passkey `Server::dispatch` & Hardened Join Bootstrap
  - layer: L2
  - depends_on: [SEC-001, plt#PLT-000, plt#PLT-001, plt#PLT-003, plt#PLT-006]
  - owned_paths: src/rpc/, include/harnessfs/rpc/, src/control/extensions/HFS-C-0039/, src/cli/extensions/HFS-C-0039/, tests/cpp/rpc/, verify/gates/SEC-002.sh
  - oracle: verify/gates/SEC-002.sh
  - tier: T1
  - budget: loc<4800
  - est_loc: 3900
  - estimate_basis: src/rpc+inc (1921 nloc) + HFS-C-0039 bootstrap/endpoint/join (1100 nloc) rewritten with official <openssl/ssl.h> mTLS 1.3 TCP sockets & concurrent worker pool (~3900 non-blank LOC)
  - canon: [EXT-TLS13, HFS-SPEC, EXT-POSIX]
  - capability: [crypto-primitives, format-schema-v2, cluster-core-types]
  - resolves: [AUD-SEC-02, AUD-SEC-03, AUD-SEC-10, AUD-SEC-12, AUD-ARCH-01, AUD-ARCH-03, AUD-ARCH-06]
  - deliverables: Implement real OpenSSL 3 (`<openssl/ssl.h>`, zero hand-typed `SSL_CTX_ctrl` integers) TCP/TLS 1.3 transport (`SSL_CTX` pinned to `TLS1_3_VERSION`, `SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT`, ALPN `harnessfs-rpc/M.m` binding) inside `src/rpc/tls/` and `src/rpc/transport/`; make `service::Server::dispatch` inaccessible except via a private passkey minted only after TLS 1.3 mutual authentication; bind hardware CRC32C framing (`hfs_crypto`) strictly inside AEAD TLS 1.3 records; fix join bootstrap (`HFS-C-0039` moved into `src/rpc/bootstrap/`): enforce server-side wall clock for token expiry (never client `now_unix_seconds`), derive PSK via HKDF from distinct secret (eliminating pass-the-hash), reject consumed/expired tokens inside `server_psk`, handle connections concurrently with bounded pool + handshake deadline (eliminating 10s single-thread DoS), delete pre-`main()` `EndpointDaemon` static constructor, compute real `SafetyProof` (no hardcoded `true`s), roll back failed joins atomically, fail closed on `--plan` network errors, and accept secrets via `--token-file` / stdin fd (never CLI `argv`).
  - verification: Plaintext TCP, TLS 1.2, untrusted cert, expired cert, MITM CRC-recomputed byte flip all rejected at TLS record layer; expired join token with client `now_unix_seconds=1` rejected with `token_expired`; stalled silent TCP client does not delay concurrent valid join (`< 1s`); `hfsd --help` with `HFS_BOOTSTRAP_LISTEN` opens `0` sockets; `/proc/<pid>/cmdline` never contains join token.

- [ ] [SEC-003] Real OpenSSL X.509 CA Certificate Chain, Fingerprint, EKU & Revocation Verifier + Identity Mapper
  - layer: L2
  - depends_on: [SEC-002, plt#PLT-001, plt#PLT-003]
  - owned_paths: src/security/, include/harnessfs/security/, tests/cpp/security/, verify/gates/SEC-003.sh
  - oracle: verify/gates/SEC-003.sh
  - tier: T1
  - budget: loc<3500
  - est_loc: 2300
  - estimate_basis: src/security+inc (865 nloc) + real OpenSSL X509_STORE/X509_VERIFY_PARAM verification, CA fingerprint pinning, EKU/CRL checks & Raft rotation tests (~2300 non-blank LOC)
  - canon: [EXT-TLS13, HFS-SPEC]
  - capability: [crypto-primitives, format-schema-v2]
  - resolves: [AUD-SEC-02]
  - deliverables: Replace boolean `chain_verified` checks in `src/security/ca/ca.cc` with real OpenSSL `X509_STORE_CTX` signature and trust-chain verification against Raft-replicated CA public key fingerprints; preserve full 32-byte CA fingerprint, serial number, EKU (`client_auth`/`server_auth`), and CRL/revocation list when projecting `TrustSnapshot` into `rpc::tls::AuthenticationPolicy` (fixing `ca.cc:355-371` fingerprint drop); enforce bounded cert lifetimes and overlap-window CA rotation live on active TLS connections.
  - verification: Rogue-CA-signed DER X.509 cert reusing active `issuer_generation` fails with `untrusted_issuer`; wrong EKU or revoked serial rejected; live CA rotation overlaps cleanly and rejects retired CA after `accepted_before_unix_seconds`.

- [ ] [SEC-004] Asymmetric Ed25519 Capability Tokens, Replay/Revocation Ledger, Raft-Bound `CommitProof` & Strict-Term Session Fencing
  - layer: L2
  - depends_on: [SEC-002, SEC-003, plt#PLT-001, plt#PLT-002, plt#PLT-003]
  - owned_paths: src/capability/, include/harnessfs/capability/, src/session/, include/harnessfs/session/, tests/cpp/capability/, tests/cpp/session/, verify/gates/SEC-004.sh
  - oracle: verify/gates/SEC-004.sh
  - tier: T1
  - budget: loc<4500
  - est_loc: 3300
  - estimate_basis: src/capability+inc (1287 nloc) + src/session+inc (804 nloc) + Ed25519 asymmetric verify, revocation/replay set, live session AuthZ binding & fencing tests (~3300 non-blank LOC)
  - canon: [EXT-ED25519, EXT-RAFT, HFS-SPEC]
  - capability: [crypto-primitives, durable-wal-engine, format-schema-v2]
  - resolves: [AUD-SEC-08]
  - deliverables: Replace shared symmetric HMAC `SigningKey` on verifiers with asymmetric Ed25519 (`hfs_crypto`: metadata leader holds private key, storage verifiers hold public keys only); add `Verifier::revoke_issuer()` and bounded spent-`token_id` replay/revocation tracking; bind `authorization::Gate::authorize()` directly to live `session::StateMachine` & server clock (removing caller-supplied `session_active`/`now` booleans); authenticate `fencing::Authority` `CommitProof` via Raft quorum certificate; generate `session::fencing_epoch` from CSPRNG; check session liveness, fencing, and term monotonicity BEFORE idempotency-cache lookup in `session::StateMachine::apply()` (`session.cc:362-377`); use `CRYPTO_memcmp` + `SecretBuffer` (`OPENSSL_cleanse`) everywhere.
  - verification: Compromised verifier key dump contains zero private signing keys; revoked issuer/token fails verification; tombstoned/fenced session replaying cached `request_id` returns `fenced`/`stale_term`; `-O2` disassembly confirms branch-free constant-time compare.

- [ ] [SEC-005] Production POSIX Permission, ACL, SUID/SGID & Xattr Quota Security Engine (Wired Live into FUSE)
  - layer: L2
  - depends_on: [plt#PLT-001, plt#PLT-006]
  - owned_paths: src/client/security/, include/harnessfs/client/security/, tests/cpp/client/security/, verify/gates/SEC-005.sh
  - oracle: verify/gates/SEC-005.sh
  - tier: T1
  - budget: loc<3500
  - est_loc: 2200
  - estimate_basis: src/client/security + inc (690+190 nloc) + PosixAuthEnforcer implementation, multi-UID/ACL/SUID/xattr-quota adversarial suite (~2200 non-blank LOC)
  - canon: [EXT-POSIX, HFS-SPEC]
  - capability: [cluster-core-types]
  - resolves: [AUD-SEC-04, AUD-SEC-09]
  - deliverables: Implement `PosixAuthEnforcer` (`PLT-006`) backing live FUSE `open`, `access`, `setattr`, `create`, `unlink`, `rmdir`, `rename`, `link`, `*xattr`, and `*acl`; fix `create()` SGID privilege escalation (`security.cc:473-490`) by clearing `S_ISGID` when `uid != 0 && !is_member(caller, gid)` and clearing SUID/SGID on non-root `chown` and data writes; account for `name.size() + value.size()` AND strict max xattr count (<= 1024, matching on-disk decode cap so write can never corrupt remount); reject `AclType::access` on symlinks (`EOPNOTSUPP`); validate `system.posix_acl_*` binary payloads before persistence.
  - verification: Multi-UID test suite: UID 1001 denied `chmod`/`chown`/`unlink`/`open` on UID 1000 `0600` file (`EACCES`/`EPERM`); non-member creating `02755` file in `02777` group dir receives cleared `S_ISGID`; 1,025th or zero-value xattr flood fails with `ENOSPC` without corrupting remount; symlink access ACL fails `EOPNOTSUPP`.

- [ ] [SEC-006] Device-FD TOCTOU Elimination, Bounded `O_NOFOLLOW` Plan IO, Hardened Systemd Unit, Complete `.deb` Dependencies & Binary SPDX SBOM
  - layer: L4
  - depends_on: [SEC-001, SEC-002, plt#PLT-000, plt#PLT-001, plt#PLT-002]
  - owned_paths: src/plan/, include/harnessfs/plan/, src/topology/, include/harnessfs/topology/, packaging/, sbom/, tests/cpp/plan/, tests/cpp/topology/, tests/package/, verify/gates/SEC-006.sh
  - oracle: verify/gates/SEC-006.sh
  - tier: T1
  - budget: loc<4200
  - est_loc: 2900
  - estimate_basis: src/plan+inc (873 nloc) + src/topology+inc (448 nloc) + packaging/ (175 nloc) + binary SBOM generation & package/systemd contract tests (~2900 non-blank LOC)
  - canon: [EXT-POSIX, HFS-SPEC]
  - capability: [locked-cpp-rust-build, crypto-primitives, durable-wal-engine]
  - resolves: [AUD-SEC-10, AUD-BUILD-01]
  - deliverables: Refactor `src/topology/device/` to open target block devices ONCE with `O_NOFOLLOW | O_CLOEXEC`, validate `S_ISBLK` + serial/WWN via `fstat(fd)`, and pass open `fd` to formatting (eliminating path TOCTOU); add `O_NOFOLLOW | O_CLOEXEC`, `0600` CSPRNG temp files, and bounded `read_all()` limits in `src/plan/operation_plan.cc`; add `fuse3, libfuse3-3, libisal2` (and `CPACK_DEBIAN_PACKAGE_SHLIBDEPS`) + `postinst`/`prerm`/`postrm` maintainer scripts to `packaging/CMakeLists.txt`; install unit to `/usr/lib/systemd/system/harnessfs.service` with `Type=notify`, dedicated non-root `User=harnessfs`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, and minimal `CapabilityBoundingSet`; replace 22-line `NOASSERTION` stub `packaging/sbom.spdx.json` with build-time SPDX SBOM hashing actual compiled `/usr/bin/hfs` & `/usr/bin/hfsd` ELFs.
  - verification: Clean Ubuntu container installs `.deb` and passes `hfs --version`, `hfsd --version`, `dlopen(libfuse3.so.3)`, `dlopen(libisal.so.2)`, and `systemd-analyze security harnessfs.service`; symlink at plan catalog fails `ELOOP`; SBOM SHA-256 matches installed ELF binaries with `0` `NOASSERTION` fields.

- [ ] [SEC-007] Release Supply-Chain, Seccomp `AUDIT_ARCH`, ELF Normalizer & Full Adversarial Security Matrix Gate
  - layer: L5
  - depends_on: [SEC-002, SEC-003, SEC-004, SEC-005, SEC-006, plt#PLT-005]
  - owned_paths: tools/release/, tests/release/security_gate/, verify/gates/SEC-007.sh
  - oracle: verify/gates/SEC-007.sh
  - tier: T1
  - budget: loc<4200
  - est_loc: 3100
  - estimate_basis: tools/release/ (3034 nloc) targeted hardening of reproduce/normalizer/correspondence/sbom + full adversarial security test gate (~3100 changed LOC)
  - canon: [HFS-SPEC, HFS-CBP, EXT-ED25519]
  - capability: [cluster-test-harness, crypto-primitives]
  - resolves: [AUD-SEC-11, AUD-VERIF-03]
  - deliverables: Fix `tools/release/reproduce/src/lib.rs:500-538` seccomp BPF to check `seccomp_data.arch == AUDIT_ARCH_*` at instruction 0 (blocking 32-bit/x32 syscall bypass), also block `io_uring_setup`/`sendmsg`/`recvmsg`, and pre-build the BPF buffer before `fork()` so `pre_exec` performs zero heap allocations; fix `tools/release/reproduce/normalizer.cc:110-126` to reject any stripped section whose `[sh_offset, sh_offset+sh_size)` overlaps any `SHF_ALLOC` section or `PT_LOAD` segment; inspect `.deb` archive members for traversal/symlink escapes BEFORE `dpkg-deb --extract` in `tools/release/correspondence/src/lib.rs` with `O_CREAT|O_EXCL` CSPRNG temps; replace relative `"openssl"` PATH/substring checks in `tools/release/sbom` & `packaging/verify.cmake` with pinned crypto API verification; run full adversarial security matrix (TLS downgrade, token replay, SUID escalation, handle guessing, OOM bomb, seccomp 32-bit escape, ELF overlap).
  - verification: Crafted ELF with `.comment` overlapping `.text` rejected by `normalizer`; BPF disassembly asserts instruction 0 validates `seccomp_data.arch`; all adversarial security tests pass with ASan+UBSan+TSan enabled.

## Decisions

- DECIDE capability_signature_scheme=ed25519_asymmetric because sharing symmetric HMAC signing keys across every storage verifier allows any single compromised storage node to forge cluster-wide capability tokens; Ed25519 keeps private signing material strictly on metadata leaders.
- DECIDE seccomp_pre_exec_alloc=prebuild_before_fork because allocating `Vec` inside `CommandExt::pre_exec` in a multi-threaded Rust process is async-signal-unsafe and risks deadlocking on allocator locks.
