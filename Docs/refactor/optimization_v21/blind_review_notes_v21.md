# Campaign 2 Mode 3 Cross-Family Anonymized Blind Review Notes

- **Seal ID**: `e823b6fa62beb1cbaf4392722a4921dc` (`Docs/refactor/optimization_v21/rounds_manifest_v21.json`)
- **Anti-Leakage Audit**: `0` symlinks, `0` leaked round numbers/commit SHAs/`V21-GRILL` tags/`master_sealed_map` references across all 4 sanitized candidate workspaces (`cand_01..cand_04`).
- **Independent Cross-Family Non-Author Reviewers**:
  1. **`reviewer-gemini`** (fresh read-only Gemini `pro` subagent restricted exclusively to `v21_blind_reviewer_root/`)
  2. **`reviewer-codex`** (fresh ephemeral `codex exec --yolo --ephemeral -m gpt-6.3-astra -c 'model_reasoning_effort="high"'` restricted exclusively to `v21_blind_reviewer_root/`)

## Unsealed Ranking & Scores

| Blind ID | Unsealed Round | Tree SHA | `reviewer-gemini` | `reviewer-codex` | Mean Score | Mean Rank | Selection |
|---|---:|---|---:|---:|---:|---:|---|
| **`cand_04`** | **Round 3** | `0fe5f63b5f8b82757338f5354e765d9ce4ca502d` | **`97.5` (#1)** | **`89.0` (#1)** | **`93.25`** | **`1.0`** | **SELECTED (`2/2` unanimous pass, `over_optimization_detected: false`)** |
| `cand_02` | Round 2 | `41b89fb0defb32e29032b1bd2c7bb986db107b74` | `71.6` (#2) | `58.0` (#2) | `64.80` | `2.0` | Disqualified (`0/2` pass) |
| `cand_03` | Round 1 | `db8e26752ccc64dc9b101d1e346454a4292c08ae` | `49.1` (#3) | `48.0` (#3) | `48.55` | `3.0` | Disqualified (`0/2` pass) |
| `cand_01` | Round 0 | `1658b865d2afcc916647b88d5b0cc581ccceb780` | `14.5` (#4) | `16.0` (#4) | `15.25` | `4.0` | Disqualified (`oracle_failed`) |

## Transparent Implementation-Time Polish Notes Preserved from Blind Reviewers (Zero Hidden Flaws)

Both reviewers unanimously selected Round 3 (`cand_04`, mean `93.25 >= 92.0`) as the strongest and most internally consistent architecture, while logging these concrete implementation-time refinements to enforce directly in `PLT-013`/`VER-010`/`MESH-011` code & golden vectors:

1. **`HFGP` v2.1 Mask Equality (`VER-010`)**: Enforce `required_features == (committed_mask & kGcRelevantFeaturesMask)` explicitly in `HFGP` v2.1 verification alongside `(committed_mask & 0x01F0ULL) != 0`.
2. **`QuorumCertV21` Preimage (`PLT-013`)**: Derive `old_quorum_min`, `new_quorum_min`, and per-signer `config_role_mask` deterministically from the certified `old_config_digest` / `new_config_digest` configurations (never trusting unchecked wire fields) and include `old_quorum_min`/`new_quorum_min` in the domain-separated signing preimage.
3. **`HFSL` State-3 vs State-4 Certificate Binding (`MESH-011`)**: `SovereignSealCert` signs `HFSL` at `seal_state = 3 (SEAL_COMMITTED)`; each node stores `(HFSL[state=3], SovereignSealCert)` durably, and `seal_state = 4 (SEALED)` is emitted as the local/cluster watermark once all `N` nodes acknowledge receipt of that immutable certificate.
4. **Monotonic `EncodedHandle.exposed_generation` Across Slot Reuse (`VER-001`/`VER-011`)**: Allocate `exposed_generation` from a persisted cluster-global or per-slot strictly monotonic `u64` counter stored alongside `slot_generation` in RocksDB `cf_overlays` (never resetting to `1` across slot reuse!).
5. **Minor Prose/Portability Nits**: Update `PLT-013` summary wording from `ApplyBundle prepositioning` to `Raft-embedded ApplyBundle`, and resolve `B3EHIVE_BIN`/`PYTHON_BIN` via `shutil.which` with env overrides in `verify_v21_extension.py` when porting outside macOS Homebrew.
