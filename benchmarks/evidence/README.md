# Community evidence v1

`harnessfs-community-evidence-v1` is a canonical, line-oriented evidence
bundle. It deliberately has no optional fields: a bundle contains the sealed
protocol and run digests, every manifest axis, every paired block, and every
raw outcome. Fields are tab-separated and opaque bytes are lower-case hex.

The first line is `HFS_COMMUNITY_EVIDENCE_V1`. The manifest records are followed
by `manifest_sha256`, then the sorted sample records, and finally
`bundle_sha256`. The manifest digest covers the header and all manifest records
before its own line. The bundle digest covers every byte before its own line,
including `manifest_sha256`; the final file must end in one newline.

Manifest records are, in order: `protocol_sha256`, `preregistration_sha256`,
`sealed_at`, `scored_results_not_before`, `observed_at`, `repetitions`,
`bootstrap`, `margin_ppm`, `system`, `cell`, `block`, `threshold`, and `claim`.
The `sample` record contains the derived run identity, cell/system/block axes,
status, correctness, durability profile, timestamps, all required metrics,
raw outcome bytes and parser input bytes, plus their individual SHA-256
digests. The parser rejects unknown records, duplicate identities, non-canonical
ordering, missing metrics, and any digest mismatch.

The analysis crate verifies the sealed protocol digest, completeness of the
Cartesian system × cell × block matrix, paired SplitMix64 bootstrap intervals,
thresholds, release composites, and claims. Markdown reports include every raw
sample (including failures), all metric summaries, each oracle decision, and a
report checksum over every public field.
