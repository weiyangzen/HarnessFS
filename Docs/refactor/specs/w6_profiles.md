# Wave-6 Frozen Qualification Profiles Specification (`M-055`)

- **Schema**: `harnessfs.w6.qualification_profiles.v1`
- **Frozen Artifact**: `compatibility/w6/qualification_profiles.json`
- **Canonical Unsigned SHA-256**: `4b9fce63faef5252c3ca5655952ba53d55b128cc4887be73553ac75677dbedce`
- **Signer Key ID**: `hfs-w6-m055-t0-ephemeral-ed25519-v1` (`deterministic_ephemeral_t0_test_key` for local `T0` cryptographic verification; production `T2`/`T2+` releases re-sign with hardware-backed release key)
- **Total Frozen Entries**: `154` (`22` `INITIAL_QUALIFICATION_TARGETS` geometries × `7` admissible `shard_bytes` in `[4 KiB .. 16 MiB]`)

## Fail-Closed Verification Rules

1. Consumers (`Docs/refactor/verify/advisor_query.py`, `src/raid/advisor/`, `tools/build/w6/`, `PLT-014`, `GIT-015`, `HRAID-012`, `M-060`) MUST recompute `SHA-256(canonical_json(manifest without manifest_sha256 and ed25519_signature_hex))` and reject any mismatch with `E_UNQUALIFIED_PROFILE`.
2. Consumers MUST cryptographically verify the 64-byte (`128`-hex) Ed25519 signature over the exact canonical unsigned payload bytes using `signer_public_key_pem` (or pinned operator key). Arbitrary hex strings or unsigned manifests MUST NEVER produce `QUALIFIED_SIGNED`.
3. `M-055` binds the predecessor lock directly to `M-050` (`13a4715f27b4b99a16b03fbef17af802110b71b8`, `m050_qualification.yaml` SHA-256 `3b78f0de376668a9e38102214896f6770b861268e93d481feb2b0a360ba4531e`, `final_master_gate_id = HFS-C-0060`) and fixes the independent Wave-6 successor evidence namespace to `Artifacts/w6/`.
4. Hardware sign-off honesty: `hardware_signoff_status` explicitly records `T0_STRUCTURAL_CANDIDATE_AWAITING_T2_T2PLUS_LAB`; physical `T2`/`T2+` bare-metal qualification (`GIT-015`, `HRAID-012`, `M-060`) cannot pass on macOS and exits `77` (`UNQUALIFIED_ENV`) outside qualified hardware labs.
