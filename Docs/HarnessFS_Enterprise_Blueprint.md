# HarnessFS Enterprise Blueprint

Phase: 2 — closed-source Enterprise additions on one sealed, accepted Community
release.

The [design specification](HarnessFS_Design_Specification.md) remains the
product contract. The [Community blueprint](HarnessFS_Community_Blueprint.md)
owns Phase 1. This file is the sole authoritative implementation checklist only
while Enterprise Phase 2 is active. It never reopens, replaces, or weakens the
Community checklist. Headings are presentation groups; only explicit
`depends_on` edges order work.

## 1. Phase Boundary and Authority

- Community Phase 1 must finish at `HFS-C-0060`, enter phase drain, publish its
  signed release capsule, and resolve every Community claim, handoff,
  integration, repair, validator, and task-local process/socket before Phase 2
  opens. In `community_then_enterprise` mode it deliberately retains the shared
  controller, scheduler, cron marker, execution specification, phase selector,
  ledgers, durable evidence, and referenced runtime needed for promotion.
  Global cleanup at the Community boundary is forbidden; `community_only` is
  the separate terminal mode in which Enterprise never activates.
- Until promotion this blueprint is a sealed successor: no Enterprise worker,
  validator, claim, optional candidate, checkbox, or derived count may start or
  change. The sole exception is the pre-first-Community-claim bootstrap graph
  migration in §1.3: its identity-scoped setup principal may rewrite only the
  still-unclaimed sealed-successor blueprint and metadata named there, before
  this prohibition becomes binding. Master must first durably fsync the
  Community phase-handoff absence report. The phase promoter then performs one
  compare-and-swap of
  `Artifacts/execution/blueprint_state.yaml` whose complete expected tuple is
  `{active_phase=community, authoritative_path=Docs/HarnessFS_Community_Blueprint.md,
  authority_epoch, blueprint_generation, blueprint_digest}` and whose complete
  replacement tuple is `{active_phase=enterprise,
  authoritative_path=Docs/HarnessFS_Enterprise_Blueprint.md,
  new_authority_epoch, enterprise_blueprint_generation,
  enterprise_blueprint_digest}`. Every field is digest-fenced; partial-field
  updates are invalid.
- In the selector, `blueprint_digest` is the canonical structural digest of the
  normalized authoritative blueprint excluding mutable checkbox marks,
  `evidence` values, and derived count/status text. Ordinary claim harvest,
  evidence reconciliation, checkbox transition, and derived-status refresh do
  not advance `blueprint_generation` or this digest; matching live claims remain
  valid when the phase tuple and their dependency-acceptance digests still
  match. Only a §1.3 graph/contract mutation advances the generation and
  structural digest after admission drain.
- The terminal accepted checklist-state digest is canonical and
  non-self-referential: hash the structural digest plus the sorted tuples
  `(item_id, final_mark, evidence_artifact_content_digest)` for every static and
  dynamically admitted item. Markdown rendering, derived count/status text,
  and the external post-state commit/capsule-index record that stores this
  digest are excluded. It is evidence, never a selector field. The terminal
  release manifest contains the structural digest but not its own resulting
  checklist-state digest; §7 fixes the post-acceptance sequence.
- The identity-scoped Enterprise post-state principal is dormant until
  `HFS-E-0021` is `[x]`. Its immutable signed card pins the authority tuple,
  structural digest, sorted final item/evidence-content-digest tuples, and
  `HFS-E-0021` release-manifest content digest and the already durable exact
  `Artifacts/enterprise/execution/final_loc_reconciliation.yaml` digest. It may create exactly
  `Artifacts/enterprise/evidence/HFS-E-0021/post_state_commit.yaml` and no
  other path. Create, retry, and fsync require exact equality with the current
  Enterprise selector five-tuple; an epoch/path/digest change fences replay.
  It cannot change either blueprint, the phase selector, product or package
  content, checklist marks/evidence, runtime ledgers, or any other evidence
  artifact.
- Promotion crash injection covers every write/fsync/rename/lease boundary and
  proves recovery observes exactly the complete old tuple or complete new
  tuple, never `none`, `both`, or a mixed tuple. Before the switch, every
  Enterprise claim/mutation is rejected; after it, every Community
  claim/checkbox/derived-count mutation and every old-epoch result is rejected
  or quarantined. This evidence is durable before Enterprise admission.
- The successful promotion CAS makes this file the only authoritative
  checklist, but admission remains closed until exact signed
  `Artifacts/evidence/community_phase_handoff/promotion_cas_result.yaml` is
  durable. Only then is Master-only root `HFS-E-0001` eligible; it imports
  the exact Community capsule before any worker or validator admission. The
  Community blueprint, source tree, packages, evidence, and final validation
  registry remain immutable read-only inputs. No controller run, scheduler
  lease, status surface, or checkbox transaction may treat both blueprints as
  active authorities.
- A Community refresh is never selected by a floating tag. The Enterprise
  controller first drains all admission and resolves or retires every live
  claim and provisional handoff, then reopens `HFS-E-0001`. Every descendant
  whose evidence pins the previous capsule-index digest becomes unfinished. No old
  result or acceptance revives after the new capsule is accepted.
- Enterprise is a private additive layer. Community remains independently
  buildable, testable, installable, and useful from its public source and
  package alone. Enterprise workers may not edit Community source or move a
  Community correctness, recovery, performance, or security capability behind
  an entitlement check.

### 1.1 Checklist protocol

- Enterprise checklist IDs match `HFS-E-[0-9]{4}`. Headers match exactly
  `^- \[( |_|x)\] \`(HFS-E-[0-9]{4})\``. IDs are permanent, unique, never
  renumbered, and never reused. Every static or dynamically `admitted` ID remains
  a real checklist node in every later generation; it cannot be deleted,
  tombstoned out of final closure, or replaced by a new identity. A split keeps
  the original node and its accumulated LOC lineage and assigns only
  still-unattributed future work to new nodes, never earlier changed lines.
- Static Enterprise IDs are `HFS-E-0001` through `HFS-E-0067`; Community IDs
  use the disjoint `HFS-C-*` namespace. The former unified-plan IDs
  `HFS-0036` (entitlement), `HFS-0032` (five voters), and `HFS-0050`
  (two-domain raid6 gate) map historically to `HFS-E-0003`, `HFS-E-0004`, and
  `HFS-E-0015`. They had no accepted evidence, are not aliases, and are not
  valid dependencies or checklist identities in either phase.
- `[ ]` means unimplemented, unverified, inactive, or returned for repair.
  `[_]` means a checksum-valid, self-tested worker handoff was harvested and
  canonical Master acceptance remains. `[x]` means the Master integrated the
  result, reran its declared gates from the canonical private checkout, and
  wrote a durable acceptance manifest.
- Workers never edit this blueprint and never write `[x]`. The controller may
  write `[_]` only after harvesting a schema-valid immutable handoff. Only the
  canonical Master writes `[x]` or returns an item to `[ ]`. Both `[ ]` and
  `[_]` are unfinished; a dependency closes only at `[x]`.
- `depends_on` is complete. Duplicate IDs, unsupported marks, missing edges,
  cycles, a node other than `HFS-E-0001` without `HFS-E-0001` as a transitive
  ancestor, or a validation profile without an accepted producer ancestor are
  hard failures, except for explicitly frozen baseline profiles whose owner,
  full registry entry, and specification digest predate phase work. Document
  order creates no dependency.
- Every item declares `kind`, `execution_mode`, `change_class`, `technology`,
  `loc_budget`, `depends_on`, `owned_paths`, `deliverable`, `acceptance`,
  `validation`, and `evidence` exactly once. `registers_profiles` and
  `design_ref` are optional. `milestone gate`,
  `release gate`, `measured decision`, and `final Master gate` items use
  `execution_mode: master_only` and cannot receive ordinary worker claims.
  The only allowed modes are `worker` and `master_only`; an implementation or
  independent validation node in any dynamic mini-DAG uses `worker`, while its
  acceptance gate uses `master_only`.
- Every claim and acceptance card pins `active_phase=enterprise`,
  `authoritative_path=Docs/HarnessFS_Enterprise_Blueprint.md`, the exact
  `authority_epoch`, Community capsule-index digest, private baseline, Enterprise
  blueprint generation/canonical structural digest, complete dependency acceptance digests,
  validation-registry digest, exact writable/read-only paths, execution mode,
  actor identity, repository lease, and retry budget. Reopening an accepted
  dependency invalidates all descendants pinned to its old acceptance digest;
  a phase/path/epoch mismatch fails closed and cannot be repaired in place.
- An accepted item replaces `evidence: pending` with a durable reference of
  shape `sha256:<digest>@Artifacts/enterprise/evidence/<item-id>/<file>`.
  A `[_]` item instead names one `self_tested` handoff with baseline, patch,
  result, command/outcome, and artifact digests. The `[x]` evidence and distinct
  Master acceptance reference both mean the immutable pre-audit manifest
  candidate—not the later generated envelope—whose content digest is
  already known and which declares fixed LOC-report/comparison paths and schemas
  without their resulting digests. A separate post-audit generated acceptance
  envelope binds that candidate digest, executor aggregate/addenda, auditor
  report, comparison, and prepared-state-patch digest; it is not the reference
  named by `[x]` and never becomes the
  blueprint evidence artifact, checklist-state input, or item LOC input. Worker
  evidence alone never satisfies `[x]`.

### 1.2 Technology and LOC contract

`change_class` is exactly `code-bearing` or `non-code`. `technology` is a
single-line JSON object with exactly `primary`, `allowed`, `artifact_role`, and
`ffi`. `primary` is one of `c11`, `cpp20`, `rust`, `mixed`, or
`not_applicable`; every member of `allowed` is one of `c11`, `cpp20`, or
`rust`. A `non-code` item uses `primary: not_applicable` and `allowed: []`.

- Product behavior remains C++20 inside the existing `hfsd` executable and
  `hfs` CLI. C11 is allowed only for a deliberately thin, versioned ABI:
  `extern "C"`, fixed-width types, explicit buffer ownership, no exceptions or
  unwinding across the boundary, opaque handles, versioned vtables, and
  deterministic error codes. It is not a second product implementation.
- Rust is preferred for memory-safe entitlement, policy, cryptographic-chain,
  and certificate kernels and for independent validators, benchmark tools, and
  leak scanners. A product Rust kernel is linked into `hfsd`/`hfs` through the
  thin C11 ABI; an independent Rust tool runs only during build, validation, or
  release and is not shipped or operated as a daemon, agent, sidecar, or web
  service. No item may add a product process beyond the frozen artifact shape.
- `technology.allowed` is a ceiling, not permission to mix languages without
  the declared `artifact_role` and `ffi`. Master rejects an undeclared language,
  ABI surface, process, generated binding, or ownership convention.

`loc_budget` is a single-line JSON object with exactly `metric`,
`planned_max`, and `max_exclusive`. Its metric is always
`canonical_handwritten_delta_ploc_v1`, `planned_max` is an integer at most
`4800`, and `max_exclusive` is exactly `5000`. There is no waiver, exception,
roll-up, percentage tolerance, or post-hoc reassignment.

The metric counts the complete item lineage—initial claim, every retry, repair,
rebase, worker replacement or retirement, Master conflict resolution,
integration amendment, reopen, and acceptance fix—against its immutable
canonical origin. A checksum-chained append-only lineage manifest records every
event and patch digest in order; none of those transitions resets, replaces, or
discards earlier attributed work. The metric sums every added and deleted
physical line, including blank lines, in first-party product, test, tool,
benchmark, build, schema, configuration, template, and documentation files for
each lineage event rather than using an origin-to-final net diff. A modification
therefore counts its deleted old line and added new line; a move or rename counts
deletion plus addition. Splitting or squashing commits, generated formatting,
changing workers, retiring a result, or moving work between worker and Master
does not reduce the total.

Generated output is excluded only when a pinned first-party generator,
template/input set, exact argv, toolchain, and their digests reproduce each
declared output byte-for-byte; the generator, templates, inputs, and tests still
count. Vendored output is excluded only when it is unmodified, pinned by
upstream source/version/digest, recorded in the accepted SBOM and license
provenance, and reproducibly matches that artifact; every local patch makes the
touched content first-party and counted. Raw benchmark samples may be excluded,
but every producer, adapter, scheduler, parser, statistic, fixture generator,
and report template counts. Unknown classification or incomplete provenance
fails closed rather than counting as zero.

Every `worker` claim/result, including a validation-node worker, includes an
executor `loc_report` with immutable origin, ordered event/patch digests,
changed paths, per-event and per-file additions/deletions,
exclusions/provenance, and cumulative lineage total. A `master_only` node never
receives a worker claim; its scoped Master executor produces the corresponding
first report over its own complete lineage. Every controller or Master
authoritative state transition—including harvest `[ ] -> [_]`, repair/reopen to
`[ ]`, evidence, checkbox, and derived count/status changes—first appends its
exact normalized prepared patch bytes and digest as an executor addendum; the
auditor replays it and only the audited identical bytes may commit. Every later Master conflict or
integration amendment, acceptance fix, immutable acceptance/release-manifest
candidate, and exact prepared checklist/evidence/count/status patch appends a
signed executor addendum; the final executor aggregate sums every event instead
of replacing the earlier worker total. The manifest candidate declares fixed
LOC-report/comparison paths and schemas but never contains its own resulting
report or comparison digest. Before acceptance, the canonical Master freezes
the exact normalized state-patch bytes and digest without committing them. In
either mode, a distinct identity-scoped LOC auditor independently checks out the
immutable origin, replays the complete claim/repair/rebase/reopen and integration
manifests including the manifest candidate and prepared state patch, compares
the replayed candidate with the integrated canonical tree so an unlogged change
cannot disappear, and recomputes the same schema without write permission; an
origin-to-final net diff alone is never accepted. Only a matching final executor
aggregate and auditor report authorize atomic commit of those exact digest-bound
state-patch bytes; any later regeneration or amendment invalidates acceptance.
The post-audit generated, non-self-referential acceptance envelope records both
mode-aware reports, their comparison, manifest-candidate digest, and prepared-
state-patch digest without becoming the blueprint evidence artifact or a
checklist-state or LOC input. The independent
auditor may write only the exact generated report path frozen per item and, for
the terminal gate, exact
`Artifacts/enterprise/execution/final_loc_reconciliation.yaml`; it has no source,
blueprint, release-manifest, selector, or checklist permission. The
pre-frozen `item-loc-budget` profile rejects a missing/mismatched report, an
undeclared changed path, a lineage total above `planned_max`, or a total greater
than or equal to `max_exclusive`. `[_]` and `[x]` are forbidden on failure.
Before a lineage exceeds its immutable `planned_max` or approaches `5000`, the
controller stops assigning new work and may split only still-unattributed future
work into additional bounded nodes through §1.3; the original node and every
line already attributed to it remain unchanged. Once either independent total
reaches `5000`, the current release/run lineage is terminally failed: no split,
retry, reopen, reassignment, waiver, or new ID can repair it, and only a new
release/run may continue while retaining the failed lineage as evidence.
`non-code` still counts handwritten schemas, configurations, templates, and
documents; a zero-budget gate may write only deterministic generated evidence
whose provenance passes the exclusion rule.

### 1.3 Optional two-stage selectors

`HFS-E-0012` and `HFS-E-0013` are Stage A measured decisions. Their candidate
catalogs begin `inactive`; an inactive, unassessed, rejected, or deferred
candidate is not a checklist node, is never dependency-ready, and must never
receive a claim, task root, validator lease, or writable path.

Acceptance of either decision performs exactly one of these Stage B outcomes
for every candidate:

1. `deferred`: preserve the benchmark or threat-model evidence and reason;
   create no checklist item; or
2. `admitted`: under admission drain and the repository lease, allocate
   never-used IDs monotonically from `HFS-E-0068` upward for at least four
   active nodes: a bounded contract node, one or more bounded implementation
   nodes, a bounded independent validation node (all three use
   `execution_mode: worker`), and a Master-only acceptance
   gate. Each node declares every required field above and independently has
   `planned_max <= 4800` and actual lineage `< 5000`; predicted implementation
   work above 4800 is split across more non-overlapping implementation nodes
   before activation. The mini-DAG is `decision -> contract -> implementation
   node(s) -> validation -> gate`, with real fan-in from every implementation
   node. The gate and every new profile are attached to the Community-registry
   rerun plus the applicable scale, security, comparison, packaging,
   proper-superset, and final gates. The same transaction atomically advances
   the blueprint generation, canonical structural digest, ID ledger, counts,
   profile registry declarations, and status.

The transaction must prove unique IDs, present dependencies, acyclicity,
`HFS-E-0001` ancestry, four-role mini-DAG completeness, technology legality,
per-node LOC budgets, profile-producer ancestry, exact-path conflict safety, and
final closure. It retires every old-generation claim or provisional handoff
before activation. An admitted follow-up becomes claimable only after the new
generation is committed; a candidate record or one-node implementation is not
work authority.

Before the first Community claim—and therefore before any Enterprise claim—the
sealed-successor setup must either initialize this exact 67-node static graph or
migrate an older, unclaimed `HFS-E-0001`–`HFS-E-0021` scaffold to
`HFS-E-0001`–`HFS-E-0067` under admission drain and the repository lease. The
migration must finish before root eligibility and before any Enterprise claim,
result, handoff, acceptance evidence, or checkbox transition exists; a legacy
graph containing any such state fails closed instead of being lazily upgraded.
It preserves every previously reserved ID as never reusable and atomically
rebuilds the ID ledger, DAG, profile registry, final closure, derived counts,
generation, and canonical structural digest.

That one-time migration and every later Stage B graph mutation use a durable
write-ahead record under
`Artifacts/enterprise/execution/graph_mutations/<old-generation>-<new-generation>.wal`.
Except for the preliminary crash-safe reservation or abort ledger transition
below, before changing any graph-bundle authoritative member, the authorized bootstrap principal
or, after promotion, the controller acting under the owning measured-decision
Master card writes and fsyncs the complete expected-old and candidate-new
bundle digests for the blueprint, ID ledger, dependencies,
profile registry, final closure, counts, and status. During bootstrap the
bundle also contains and advances the sealed Enterprise-successor
generation/digest record while the active Community selector five-tuple stays
immutable; promotion later copies that already validated Enterprise
generation/digest into the replacement tuple. After promotion the bundle
instead advances only the active Enterprise generation/digest fields under the
exact ACL in §3 while preserving its authority triplet. Admission stays closed
through staging, fsync/rename, commit-marker, and recovery boundaries. Crash recovery exposes
and validates exactly the complete old bundle or the complete new bundle—never
`none`, `both`, or a mixed generation—before any claim is eligible; an
uncommitted transaction rolls back to the old bundle and a committed one
finishes the new bundle idempotently.

Exact `Artifacts/enterprise/execution/id_reservations.yaml` is a
checksum-chained append-only sequence of `(sequence, prior_digest, item_id,
state, record_checksum)` transitions. Under admission drain and the repository
lease, a separate crash-safe ledger transaction appends and fsyncs `reserved`
before candidate validation by writing exact
`Artifacts/enterprise/execution/id_reservations.next.yaml` containing the
complete verified prior ledger plus exactly one appended transition, fsyncing
that temporary sibling, writing the expected-old/candidate-new ledger digests
and state to exact
`Artifacts/enterprise/execution/id_reservations.txn.yaml`, fsyncing it,
atomically replacing the ledger, fsyncing its parent directory, marking the
transaction committed, and rereading the complete chain. The prepared
transaction retains the complete expected-old and candidate-new bytes and
digests until commit is durable. Recovery uses a digest state matrix: current
ledger equal to candidate-new plus a valid prepared transaction completes and
marks commit even if the crash preceded that mark; current ledger equal to
expected-old either completes from retained staged bytes or preserves old and
records the reservation aborted; every other ledger/stage/transaction
combination fails closed under admission drain. A rename-plus-directory-fsync
therefore cannot be mistaken for rollback, and no unverified or torn state is a
reusable allocation. The graph WAL expected-old bundle must already contain that
reservation. Commit includes the `admitted` transition in
the candidate-new bundle, so rollback restores the still-burned `reserved`
state, never the pre-reservation ledger. Rejection or abandonment writes
`aborted` with the same fixed temp/transaction paths and independent atomic
replace/fsync/reread protocol;
recovery resumes or aborts a surviving reservation and never erases or
reallocates it. Reservation precedes graph-WAL preparation; `admitted` is the
sole ledger transition inside the graph bundle. All three
states burn the ID permanently, and allocation advances monotonically above the
highest ID ever recorded. The candidate node-ID set must be a monotonic superset
of the current node set and every ledger ID ever marked `admitted`; no static,
accepted, unresolved, split-origin, or historical admitted node may disappear.
If an existing node's structural field, dependency, ownership, deliverable,
acceptance oracle, validation declaration, profile production, execution mode,
technology, or LOC contract changes, the graph transaction clears its old
evidence, returns it to `[ ]`, and recursively invalidates every accepted
descendant pinned to the old dependency or structural digest. A new generation
never preserves `[x]` for a changed node or revives stale descendant evidence.
The graph WAL includes a checksum-bound per-line structural-diff attribution
manifest. Every handwritten addition and deletion in this blueprint, registry,
status, or migration metadata belongs exactly once to an item lineage: an
existing-node field edit belongs to that node; a new node's definition and
pre-origin setup belongs to the triggering measured-decision/split node or its
own explicitly recorded pre-origin lineage before its baseline is frozen.
Unattributed, duplicate-attributed, or post-baseline-hidden structural work
blocks commit, and final executor/auditor replay includes this manifest.
Splitting or replacing a profile producer records the
old producer as superseded, transfers the profile to exactly one accepted new
producer, reconnects every consumer dependency, advances the
validation-registry digest in the same WAL bundle, and retires or reissues every
affected old-digest claim.

- `@HFS-E-0012-followups` expands to the union of `validation` and
  `registers_profiles` across active scale-fast-path follow-ups and all their
  descendants.
- `@HFS-E-0013-followups` expands equivalently for active advanced-security
  follow-ups.
- Before the owning decision is `[x]`, its selector is unresolved and every
  consumer is inactive and unclaimable. After acceptance it may expand to
  `[]` only when the signed decision manifest proves all candidates were
  explicitly deferred and no follow-up exists. Any unresolved, stale, or
  falsely empty selector is a hard failure.
- `@enterprise-option-followups` is the deterministic union of both selectors.
  `@enterprise-final-registry` includes the pre-frozen `selector-transition`
  and `item-loc-budget` baselines, the exact imported Community registry, every
  accepted static Enterprise profile, and every active follow-up profile.
  Neither selector permits an optional feature to substitute for a mandatory
  Enterprise gate.

The terminal LOC reconciliation and final acceptance of `HFS-E-0021` form an
irreversible terminal seal. After that seal, graph mutation, optional
admission, ID allocation, decision reopening, generation/digest advance, and a
WAL for any later generation are forbidden. It also permanently revokes every
ordinary controller/Master checklist, evidence, acceptance, reopen/repair,
registry, and ledger mutation authority; the general `[x] -> [ ]` permission no
longer applies. Only idempotent verification/completion of the exact committed
terminal generation, the scoped post-state commit, and Section 9 cleanup remain
authorized. Every attempted post-seal mutation fails closed.

## 2. Sealed Community Capsule and Strict-Superset Contract

The `HFS-E-0001` import bundle contains the signed, content-addressed
`HFS-C-0060` release manifest, its independent post-state Community capsule
index, and the later phase-handoff absence report and promotion-CAS record. The
release manifest's `final_master_gate_id` must equal `HFS-C-0060`; a different
or missing value fails closed. The bundle binds at minimum:

- exact capsule-index path
  `Artifacts/evidence/HFS-C-0060/post_state_commit.yaml` and schema containing
  the immutable `HFS-C-0060` release-manifest content digest, exact
  `Artifacts/execution/final_loc/community.yaml` reconciliation digest, and
  canonical accepted Community checklist-state digest;
  this external record is not an `HFS-C-0060` evidence artifact and is excluded
  from both the evidence-artifact digest and checklist-state input;

- exact `community_blueprint_path=Docs/HarnessFS_Community_Blueprint.md`, its
  final generation and selector structural digest, final accepted
  checklist-state digest, `HFS-C-0060` release-manifest content digest, capsule
  index digest, item-ID/state manifest, and counts proving zero `[ ]`,
  zero `[_]`, and all current items `[x]`;
- `run_mode=community_then_enterprise` from the capsule-pinned shared execution
  specification, the complete predecessor selector tuple, and the sealed
  Enterprise successor path/generation/structural digest;
- exact promotion record path
  `Artifacts/evidence/community_phase_handoff/promotion_cas_result.yaml` and
  schema containing both complete compared tuples, repository lease identity,
  durable exact
  `Artifacts/evidence/community_phase_handoff/absence_report.yaml` digest,
  transaction outcome, and new Enterprise authority epoch; it is shared
  transition metadata and the sole permitted post-switch write under the
  signed transition card, not Community item evidence;
- the Community phase-handoff absence-report digest proving no Community
  claim, handoff, integration, repair, validator, worker, task-local tmux
  socket, or task process remains, while explicitly inventorying the retained
  shared controller, scheduler, cron marker, selector, specification, ledgers,
  evidence, and referenced runtime rather than claiming global cleanup;
- source tag, commit/tree digest, release package and binary digests,
  exact imported `core_sha`, reproducible-build provenance, SBOM, open-source
  `LICENSE` and third-party `NOTICE` manifests;
- versioned feature, CLI/API/ABI/SPI, error/default, on-disk/wire-format,
  performance-contract, security-control, and validation-coverage manifests;
- the locked Community validation registry, including every profile's exact
  argv, environment, fixtures, oracle, artifact policy, and producer digest;
  and
- issuer identity, trust root, signature, issuance time, and revocation state.

These fields reconcile directly to the current Community authorities:
`final_master_gate_id`, Community path/generation/selector-structural digest,
counts, and the exact successor baseline come from `HFS-C-0060`; its external
`Artifacts/evidence/HFS-C-0060/post_state_commit.yaml` supplies the
`HFS-C-0060` release-manifest content digest, final-LOC-reconciliation digest,
and canonical accepted checklist-state digest; public source/package/SBOM,
provenance, license, and notice references come from its accepted
`HFS-C-0061` dependency; benchmark case/result/public-artifact completeness
comes from its accepted `HFS-C-0062` dependency; and feature/operation,
wire/on-disk schema, security, topology, registry/profile/case/result, and
accepted-evidence digests are fields required by the `HFS-C-0060` acceptance
manifest. The phase-handoff absence report and promotion-CAS record occur after
that manifest and therefore remain separately signed members of the import
bundle; they are never misrepresented as Community release-capsule fields.

Missing, unsigned, mutable, internally inconsistent, or non-final input fails
closed before any worker admission. Enterprise acceptance manifests record the
same capsule-index digest as `inherits_community_manifest`.

Define normalized, machine-readable contract sets from that capsule:

```text
F_C = Community functional capabilities
P_C = Community performance profiles, metrics, environments, and thresholds
S_C = Community security controls and negative guarantees
V_C = Community validation profiles, coverage cases, and release oracles

F_E = F_C union mandatory Enterprise function deltas union admitted options
P_E = P_C union mandatory Enterprise scale/performance deltas union admitted options
S_E = S_C union mandatory Enterprise security deltas union admitted options
V_E = V_C union mandatory Enterprise validation deltas union admitted options
```

Release requires all four *proper* inclusions: `F_C ⊂ F_E`, `P_C ⊂ P_E`,
`S_C ⊂ S_E`, and `V_C ⊂ V_E`. Exact equality, a removed or renamed
Community member without identity mapping, a weaker oracle/threshold, or an
uncovered delta blocks acceptance. Properness never relies on optional items:
5+ scale-out and lifecycle make `F_E` larger; scale SLOs make `P_E` larger;
mandatory RBAC plus tamper-evident audit make `S_E` larger; and Enterprise
scale, governance, security, packaging, leak, and comparison profiles make
`V_E` larger even if every optional candidate is deferred.

For shared two-to-four-node operation, Enterprise must preserve Community CLI,
API, ABI, error, default, on-disk/wire, POSIX, durability, recovery, HA,
performance, and security behavior. Every Community validation entry is rerun
fresh, byte-for-byte in registry configuration, against the final integrated
Enterprise artifact set and again against the exact signed private release
package when `HFS-E-0019` and `HFS-E-0021` close, with private features disabled
and enabled where applicable. An Enterprise test may add evidence but never
replace a Community oracle.

Entitlement may govern only net expansion from four to five or more storage
nodes and explicitly new Enterprise-only features. Expiration, verifier
unavailability, or license-service loss never blocks existing reads, writes,
repair, scrub, evacuation, shrinking, backup, or one-for-one identity-safe
replacement. Checks are forbidden from Community data/recovery fast paths.

### 2.1 Signed validated-scale ceiling

Every Enterprise release freezes one signed integer `N_validated >= 5` in its
package and release manifest. Because this blueprint also requires a real
at-least-16-node lane, its first accepted release cannot sign a value below 16.
`N_validated` is the maximum storage-node membership publicly supported by that
exact release; the product does not claim arbitrary or untested `N`.

- Membership admission must accept every otherwise valid net size from five
  through `N_validated` and reject `N_validated+1` and every larger net size
  with stable `validated_scale_limit` plan/RPC output before Raft membership,
  device formatting, shard placement, entitlement consumption, or other
  mutation. Rejoin, shrink, evacuation, and one-for-one replacement at the
  current membership remain continuity operations rather than expansion.
- Deterministic membership, voter, layout, capacity, repair-flow, join/rejoin,
  grow/shrink, and rejection cases are exhausted for every integer
  `N in [5, N_validated]`, with explicit boundary cases at 4, 5,
  `N_validated-1`, `N_validated`, and `N_validated+1`.
- Production-equivalent real hardware must cover exactly 5, 6, and 8 storage
  nodes, at least one topology of 16 or more, and the published maximum
  `N_validated`. The maximum-size lane may use a representative workload set,
  but must exercise real membership, placement, foreground I/O, repair, voter
  failure, upgrade, and the `N_validated+1` rejection boundary. Model or planner
  evidence may enlarge coverage but cannot replace these real lanes.
- Raising the ceiling requires a new signed release and fresh evidence for the
  newly included integer range plus all boundary and regression gates. A
  license, configuration edit, or optional fast path cannot raise it at
  runtime. Planner/model exploration above the ceiling is explicitly
  unsupported `plan_only`, never yields an apply token, and is evidence only
  for clean rejection—not a larger support claim.

## 3. Private Repository and Execution Specification

The shared repository-local specification at `Artifacts/execution/spec.yaml`
freezes `run_mode=community_then_enterprise`, the one controller and cron
identity, the phase selector/CAS schema, route policy, shared runtime and
completion surfaces, and cross-phase cleanup rules before the first Community
claim. Before promotion, its sealed successor record pins the private
phase-local attachment at `Artifacts/enterprise/execution/spec.yaml`. That
attachment freezes the private canonical root, capsule and Enterprise blueprint
path, generation, canonical structural digest, checklist parser, DAG, exact ID
ledger, validation registry,
claim/result/Master schemas, evidence roots, ownership rules, logical/startup/
live/integration/validator caps, leases, budgets, and default-vs-required
values. `HFS-E-0001` verifies both digests and the promotion record before
admission; it does not create a second controller or cron.

- Product writes are confined to enumerated exact paths narrowed from
  `enterprise/**`, `tests/enterprise/**`, `benchmarks/enterprise/**`,
  `packaging/enterprise/**`, and `Docs/private/enterprise/**`. Beyond controlled
  mutation of this authoritative public blueprint, the only public Enterprise
  release-artifact scope is Master-authored/reviewed benchmark evidence under
  `Docs/releases/enterprise-benchmarks/**`. This is a narrow publish carveout,
  not a general public write grant: only the `HFS-E-0018` Master acceptance card
  may enumerate its exact paths, and only sanitized method/report files plus
  retrieval manifests/digests for safe configurations, commands, analysis,
  raw-result references, exclusions, and correctness outcomes are permitted.
  Closed implementation details remain forbidden. Community source, public
  tests, public package contents, the capsule, and both blueprints are read-only
  to workers. `..`, absolute paths, symlink/hardlink aliases, undeclared
  rename/delete targets, path swaps, and whole-repository worker copies fail
  closed.
- Private extensions consume only the capsule-pinned public SPI/ABI. A needed
  shared-core correctness or security fix must first land in Community,
  receive a new public release capsule, and trigger the refresh protocol. A
  private fork must not become the only fixed implementation.
- Additive Enterprise formats require an explicit feature epoch, compatibility
  matrix, disable/export/downgrade procedure, and fault tests. Private code may
  not replace Community checksum, publication, fencing, recovery, or repair
  semantics.
- The Community package remains redistributable under its public license. The
  private layer has a separate EULA and provenance/SBOM. Public export scans
  permit this public Enterprise phase contract but reject closed implementation
  source, private symbols and build paths, non-public implementation
  specifications, credentials, keys, debug data, and private artifacts;
  private distribution scans reject source, credentials, build-host paths, and
  accidental copyleft/license violations while retaining auditable internal
  provenance.
- `owned_paths` below are candidate creation scopes, not concurrent grants.
  The claim planner materializes a finite approved exact path list with
  independent inodes. Overlaps create separate integration waves. Workers
  write only task-local roots and return patches/checksums; canonical
  integration and checkbox mutation belong to Master.
- Actor-scoped control-plane rights are separate from product ownership. The
  identity-scoped bootstrap-graph principal is dormant after the first
  Community claim. Before that point, one immutable setup card may authorize
  exactly the §1.3 migration writes to
  `Docs/HarnessFS_Enterprise_Blueprint.md`, exact
  `Artifacts/enterprise/execution/id_reservations.yaml`, exact
  `Artifacts/enterprise/execution/id_reservations.txn.yaml`, exact
  `Artifacts/enterprise/execution/id_reservations.next.yaml`, exact
  `Artifacts/enterprise/execution/validation_registry.yaml`, exact
  `Artifacts/enterprise/execution/status.yaml`, exact
  `Artifacts/enterprise/execution/sealed_successor.yaml`, exact
  `Artifacts/enterprise/execution/graph_mutations/commit_pointer.yaml`, and the
  one card-named exact graph-mutation WAL; it may
  not change the active Community selector five-tuple, either checklist mark or
  evidence field, Community content, product/package paths, or any other
  artifact. Its card pins the repository lease, old/new bundle digests, exact
  paths, and first-claim absence proof and expires irreversibly when the new
  bundle is durable or any Community claim becomes eligible. The
  controller may atomically manage only its exact records under
  `Artifacts/enterprise/execution/**` and harvest the active item's immutable
  handoff under `Artifacts/enterprise/handoffs/<item-id>/**`. Master may write
  that item's evidence and checklist/evidence field, except that the
  `HFS-E-0021` Master grant excludes
  `Artifacts/enterprise/evidence/HFS-E-0021/post_state_commit.yaml`. The phase
  local identity-scoped profile-registry commit principal may update only exact
  `Artifacts/enterprise/execution/validation_registry.yaml`, and only under a
  checksum-valid canonical Master acceptance card for one item with nonempty
  `registers_profiles`. The card pins the exact old registry digest,
  candidate-new bytes/digest, accepted producer-evidence digest, full profile
  entries, current authority tuple, and repository lease. Commit is an
  old-digest compare-and-swap followed by fsync/reread; the prepared registry
  delta is an executor addendum attributed to that producer's LOC lineage and
  independently replayed. It grants no blueprint, product, selector, graph,
  claim, other-producer-entry, or evidence write. Old-registry live claims must
  be proven compatible with the versioned append-only entry or retired and
  reissued; stale-digest/failure leaves the old registry authoritative and
  blocks the producer's `[x]`. The phase
  promoter alone may perform the Community-to-Enterprise selector CAS; after
  promotion, only an `HFS-E-0012` or `HFS-E-0013` Master acceptance card may
  authorize the controller's §1.3 graph transaction under the repository
  lease. That card pins both the complete expected-old authority tuple and the
  candidate-new generation/structural digest and grants exactly this
  authoritative Enterprise blueprint,
  exact `Artifacts/enterprise/execution/id_reservations.yaml`, exact
  `Artifacts/enterprise/execution/id_reservations.txn.yaml`, exact
  `Artifacts/enterprise/execution/id_reservations.next.yaml`, exact
  `Artifacts/enterprise/execution/validation_registry.yaml`, exact
  `Artifacts/enterprise/execution/status.yaml`, the Enterprise
  generation/canonical-structural-digest fields of exact
  `Artifacts/execution/blueprint_state.yaml`, exact
  `Artifacts/enterprise/execution/graph_mutations/commit_pointer.yaml`, and the
  one card-named exact graph-mutation WAL. The `HFS-E-0012` and `HFS-E-0013`
  transactions are mutually exclusive: admission drain and the same repository
  lease serialize their expected-old generation checks, WAL preparation,
  staging, commit, and recovery. Committing the candidate-new generation and
  the owning decision's acceptance is one provenance-bound WAL transaction; any
  other decision card pinned to the old generation is retired and must be
  reissued against the committed tuple before its transaction or acceptance may
  continue. The
  transaction preserves `active_phase=enterprise`, authoritative path, and
  authority-epoch invariants. No actor receives an unrestricted canonical
  write grant.
- The identity-scoped global-cleanup principal remains dormant until
  `HFS-E-0021` and its post-state commit pass Section 9. Its signed cleanup card
  pins the exact shared cron marker, scheduler identity, task-local tmux/process
  identities, locks, shared/private runtime roots, and completion-report scope
  `Artifacts/evidence/completion_cleanup/**`. It may stop or remove only those
  controller-owned surfaces and write that report; it has no product, package,
  blueprint, selector, checklist, ordinary-evidence, or unrelated-process
  permission.
- Claim identity is immutable and unique. Harvest validates item/run,
  baseline, `active_phase=enterprise`, exact Enterprise authoritative path,
  authority epoch, capsule/spec digest, blueprint generation/structural digest,
  dependency digests, task root, exact changed paths, result checksum, and
  `status=self_tested` before pruning.
  Claim, result, and Master-acceptance schemas all require and compare those
  three phase-authority fields; a mismatch fails harvest or acceptance rather
  than being repaired across epochs. Repair reuses the same task, thread,
  active goal, and claim identity unless Master retires it. Late or mismatched
  results are quarantined.
- If Codex is selected, transport is exactly one task-local tmux server/socket,
  one interactive Codex TUI process tree, one private writable `CODEX_HOME`,
  and exactly one authenticated active `/goal` per claim. App-server,
  `codex exec`, shared daemons/tmux/state, no-tmux workers, or fallback routes
  are forbidden. A lane counts live only after route, cwd, PID/start time,
  thread, goal, and task-local registry authentication.
- Scheduler admission accounts separately for logical claims, startup lanes,
  authenticated live turns, integration, CPU/accelerator validators, exact
  path conflicts, load, memory/swap, PIDs, disk, and external limits. It never
  launches lane `N+1`; every underfill records a specific reason. Each tick
  harvests before prune, integrates bounded dependency-ready results, releases
  the global lease before slow work, and pumps bounded startup waves to the
  admitted target.

### 3.1 Imported and Enterprise validation profiles

`HFS-E-0001` imports the exact locked Community registry as
`@community-final-registry`; it does not recreate or relax its entries.
`selector-transition` and `item-loc-budget` are pre-frozen shared-specification
baseline profiles whose complete entries and specification digest predate the
first Community claim. Every other new profile becomes consumable only after
its producer is Master-accepted.

| Profiles | Producer |
|---|---|
| `selector-transition` | pre-frozen shared execution specification; phase promoter produces provisional evidence and `HFS-E-0001` consumes it |
| `item-loc-budget` | pre-frozen shared execution specification before the first Community claim; every Enterprise item consumes it |
| `@community-final-registry` | signed Community capsule imported by `HFS-E-0001` |
| `enterprise-private-build` | `HFS-E-0022` |
| `enterprise-boundary`, `enterprise-superset-lint` | `HFS-E-0023` |
| `enterprise-entitlement-core`, `enterprise-scale-admission`, `enterprise-entitlement` | `HFS-E-0024`, `HFS-E-0025`, `HFS-E-0026` |
| `enterprise-five-voter-membership`, `enterprise-five-voter-recovery`, `enterprise-five-voter` | `HFS-E-0027`, `HFS-E-0028`, `HFS-E-0029` |
| `enterprise-pg-placement`, `enterprise-capacity-reserve`, `enterprise-repair-cert`, `enterprise-topology` | `HFS-E-0030`–`HFS-E-0033` |
| `enterprise-membership-resize`, `enterprise-membership-evacuation`, `enterprise-membership-lifecycle` | `HFS-E-0034`, `HFS-E-0061`, `HFS-E-0062` |
| `enterprise-data-relocation`, `enterprise-data-repair`, `enterprise-data-lifecycle` | `HFS-E-0035`, `HFS-E-0063`, `HFS-E-0064` |
| `enterprise-scale-recovery`, `enterprise-upgrade-retirement`, `enterprise-lifecycle` | `HFS-E-0036`–`HFS-E-0038` |
| `enterprise-rbac-core`, `enterprise-approval`, `enterprise-rbac` | `HFS-E-0039`–`HFS-E-0041` |
| `enterprise-audit-chain-core`, `enterprise-audit-chain`, `enterprise-audit-export`, `enterprise-audit` | `HFS-E-0042`, `HFS-E-0067`, `HFS-E-0043`, `HFS-E-0044` |
| `enterprise-status`, `enterprise-fleet-policy`, `enterprise-operations` | `HFS-E-0045`–`HFS-E-0047` |
| `enterprise-benchmark-protocol`, `enterprise-benchmark-workload-corpus`, `enterprise-benchmark-system-adapters`, `enterprise-benchmark-workloads`, `enterprise-benchmark` | `HFS-E-0048`, `HFS-E-0049`, `HFS-E-0065`, `HFS-E-0066`, `HFS-E-0050` |
| `enterprise-control-performance`, `enterprise-io-performance`, `enterprise-hedged-performance`, `enterprise-ec-performance`, `enterprise-repair-performance`, `enterprise-performance` | `HFS-E-0051`–`HFS-E-0056` |
| `enterprise-package`, `enterprise-provenance`, `enterprise-leak-scan`, `enterprise-release-isolation` | `HFS-E-0057`–`HFS-E-0060` |
| dynamically registered optional profiles | active `HFS-E-0012`/`HFS-E-0013` mini-DAG validation nodes and gates from `HFS-E-0068` upward |

Producer claims carry bootstrap argv that do not consume the profile being
registered. Master runs those commands during acceptance and atomically appends
the exact argv, environment, fixtures, oracle, artifact policy, producer
acceptance digest, technology declaration, and LOC-report schema through the
profile-registry commit principal and old-digest CAS above before the audited
`[x]` patch may commit. Old claims remain pinned to their prior registry digest
only when the compatibility check passes; otherwise they are retired. Hardware profiles also bind
inventory, firmware, kernel, network, topology, power, cache/fault state,
repetitions, seeds, and raw-artifact digests.

The shared specification registers `selector-transition` before the first
Community claim. Its crash oracle proves complete old-or-new selector tuples,
durable Community absence before CAS, pre-switch Enterprise rejection,
post-switch Community isolation, and the one permitted transition-result write.
`HFS-E-0001` freshly consumes it; it is not a self-produced profile.

The same specification registers `item-loc-budget` before the first Community
claim. It recomputes `canonical_handwritten_delta_ploc_v1` from immutable
baselines and lineage manifests, validates technology/FFI/process declarations,
verifies generated/vendor provenance exclusions, compares executor and
independent-auditor reports appropriate to each execution mode, and enforces
`planned_max <= 4800` and actual `< 5000` without a waiver. Every validation
array below consumes it, including Master-only gates.

Initial derived counts: `[ ] = 67`, `[_] = 0`, `[x] = 0`.
All 67 static nodes are unresolved. The only dependency-ready node is
Master-only `HFS-E-0001`; all worker, validator, and integration frontiers are
empty until it is accepted. After root acceptance, the first bounded
implementation frontier is `HFS-E-0022`. Claims, startup lanes, authenticated
live lanes, running turns, handoffs, integration, repair, and blocked queues
are initially zero. Before promotion the sealed-phase selector is the binding
reason; after promotion the missing accepted capsule lock is the binding reason.

## 4. E0 — Import and Bounded Private Boundary

- [ ] `HFS-E-0001` Import and verify the sealed Community release capsule.
  - `kind`: phase import gate
  - `execution_mode`: master_only
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"Master-only integration and evidence reconciliation; no product or validation-runner implementation","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1200,"max_exclusive":5000}`
  - `depends_on`: `[]`
  - `owned_paths`: `Artifacts/enterprise/evidence/HFS-E-0001/**`, `Artifacts/enterprise/execution/community_capsule.lock`
  - `deliverable`: immutable `HFS-C-0060` Community inheritance manifest and exact imported validation registry
  - `acceptance`: after the single phase-selector promotion CAS and exact signed `Artifacts/evidence/community_phase_handoff/promotion_cas_result.yaml` are durable, Master verifies `final_master_gate_id=HFS-C-0060`, every structural/release/checklist/capsule digest, the promotion crash matrix, Community phase drain, and the sealed Enterprise structural digest before enabling any worker or validator
  - `validation`: `["item-loc-budget","selector-transition"]`
  - `evidence`: pending

- [ ] `HFS-E-0002` Accept the private extension and strict-superset boundary.
  - `kind`: milestone gate
  - `execution_mode`: master_only
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"Master-only integration and evidence reconciliation; no product or validation-runner implementation","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":900,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0001, HFS-E-0022, HFS-E-0023]`
  - `owned_paths`: `Artifacts/enterprise/evidence/HFS-E-0002/**`
  - `deliverable`: integrated private build/SPI boundary and F/P/S/V manifest acceptance
  - `acceptance`: Master freshly proves the imported `core_sha`, thin extension ABI, self-registration, Community-read-only boundary, schema lint, licensing boundary, and superset-deletion/weakening rejection together without adding implementation
  - `validation`: `["item-loc-budget","enterprise-private-build","enterprise-boundary","enterprise-superset-lint"]`
  - `evidence`: pending

## 5. E1 — Entitlement, Scale, Governance, and Operations

- [ ] `HFS-E-0003` Accept Community and Enterprise membership boundaries.
  - `kind`: milestone gate
  - `execution_mode`: master_only
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"Master-only integration and evidence reconciliation; no product or validation-runner implementation","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1000,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0001, HFS-E-0002, HFS-E-0024, HFS-E-0025, HFS-E-0026]`
  - `owned_paths`: `Artifacts/enterprise/evidence/HFS-E-0003/**`
  - `deliverable`: integrated offline entitlement, signed `N_validated`, and continuity manifest
  - `acceptance`: Master proves offline quorum commit, renewal/expiry/outage behavior, all 5-through-`N_validated` admissions, mutation-free `N_validated+1` rejection, and rejoin/shrink/evacuation/one-for-one continuity including existing-data key access
  - `validation`: `["item-loc-budget","enterprise-entitlement-core","enterprise-scale-admission","enterprise-entitlement"]`
  - `evidence`: pending

- [ ] `HFS-E-0004` Accept five-voter mode and quorum recovery.
  - `kind`: milestone gate
  - `execution_mode`: master_only
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"Master-only integration and evidence reconciliation; no product or validation-runner implementation","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1000,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0001, HFS-E-0002, HFS-E-0003, HFS-E-0027, HFS-E-0028, HFS-E-0029]`
  - `owned_paths`: `Artifacts/enterprise/evidence/HFS-E-0004/**`
  - `deliverable`: integrated three/five-voter membership, recovery, and failure manifest
  - `acceptance`: Master proves joint consensus, checkpoint/tail restore, identity-safe replacement, rolling skew/rejoin, two independent voter losses, and minority fencing against the imported Community semantics
  - `validation`: `["item-loc-budget","enterprise-five-voter-membership","enterprise-five-voter-recovery","enterprise-five-voter","@community-final-registry"]`
  - `evidence`: pending

- [ ] `HFS-E-0005` Accept bounded-fanout large-cluster topology and placement.
  - `kind`: milestone gate
  - `execution_mode`: master_only
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"Master-only integration and evidence reconciliation; no product or validation-runner implementation","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1100,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0001, HFS-E-0002, HFS-E-0003, HFS-E-0030, HFS-E-0031, HFS-E-0032, HFS-E-0033]`
  - `owned_paths`: `Artifacts/enterprise/evidence/HFS-E-0005/**`
  - `deliverable`: integrated topology, capacity, placement, repair-certificate, and upper-bound manifest
  - `acceptance`: Master proves every integer 5 through signed `N_validated`, all declared boundary cases, one-shard-per-node, bounded fanout, heterogeneous capacity/stranding/reserve, adversarial repair-flow cuts, and mutation-free unsupported-size rejection
  - `validation`: `["item-loc-budget","enterprise-pg-placement","enterprise-capacity-reserve","enterprise-repair-cert","enterprise-topology"]`
  - `evidence`: pending

- [ ] `HFS-E-0006` Accept scale-out lifecycle and background work control.
  - `kind`: milestone gate
  - `execution_mode`: master_only
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"Master-only integration and evidence reconciliation; no product or validation-runner implementation","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1200,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0001, HFS-E-0004, HFS-E-0005, HFS-E-0034, HFS-E-0061, HFS-E-0062, HFS-E-0035, HFS-E-0063, HFS-E-0064, HFS-E-0036, HFS-E-0037, HFS-E-0038]`
  - `owned_paths`: `Artifacts/enterprise/evidence/HFS-E-0006/**`
  - `deliverable`: integrated membership, data, recovery, upgrade, retirement, and fault-lifecycle manifest
  - `acceptance`: Master proves every workflow is plan-first, bounded, observable, restart-idempotent, Community-semantic preserving, repair-reserve safe, compatible across supported minors, and fully retired/exported before Community downgrade
  - `validation`: `["item-loc-budget","enterprise-membership-lifecycle","enterprise-data-lifecycle","enterprise-scale-recovery","enterprise-upgrade-retirement","enterprise-lifecycle","@community-final-registry"]`
  - `evidence`: pending

- [ ] `HFS-E-0007` Accept mandatory least-privilege enterprise governance.
  - `kind`: milestone gate
  - `execution_mode`: master_only
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"Master-only integration and evidence reconciliation; no product or validation-runner implementation","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1000,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0001, HFS-E-0002, HFS-E-0003, HFS-E-0039, HFS-E-0040, HFS-E-0041]`
  - `owned_paths`: `Artifacts/enterprise/evidence/HFS-E-0007/**`
  - `deliverable`: integrated RBAC, service-identity, approval, separation-of-duties, and break-glass manifest
  - `acceptance`: Master accepts only a deny-by-default positive/negative matrix in which stale, cross-scope, revoked, self-approved, replayed, and expired authority fails before mutation and Community ACL/capability semantics remain unchanged
  - `validation`: `["item-loc-budget","enterprise-rbac-core","enterprise-approval","enterprise-rbac"]`
  - `evidence`: pending

- [ ] `HFS-E-0008` Accept mandatory tamper-evident audit and export.
  - `kind`: milestone gate
  - `execution_mode`: master_only
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"Master-only integration and evidence reconciliation; no product or validation-runner implementation","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1000,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0001, HFS-E-0007, HFS-E-0042, HFS-E-0067, HFS-E-0043, HFS-E-0044]`
  - `owned_paths`: `Artifacts/enterprise/evidence/HFS-E-0008/**`
  - `deliverable`: integrated audit-chain, quorum-anchor, verifier, retention, redaction, and fault manifest
  - `acceptance`: Master proves complete attribution and detection of alteration, deletion, truncation, reorder, replay, lost sink, leader change, and clock skew without logging payload data or secrets
  - `validation`: `["item-loc-budget","enterprise-audit-chain","enterprise-audit-export","enterprise-audit"]`
  - `evidence`: pending

- [ ] `HFS-E-0009` Accept CLI-first enterprise fleet operations.
  - `kind`: milestone gate
  - `execution_mode`: master_only
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"Master-only integration and evidence reconciliation; no product or validation-runner implementation","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1100,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0001, HFS-E-0004, HFS-E-0006, HFS-E-0007, HFS-E-0008, HFS-E-0045, HFS-E-0046, HFS-E-0047]`
  - `owned_paths`: `Artifacts/enterprise/evidence/HFS-E-0009/**`
  - `deliverable`: integrated one-screen status, fleet policy, compliance, canary, diagnostics, and support-flow manifest
  - `acceptance`: Master completes clean init/license/grow/policy/repair/upgrade/audit/support workflows, explains `N_validated+1`, and proves every destructive/data-moving operation remains plan-first and auditable without a mandatory database, web service, Kubernetes, or license service
  - `validation`: `["item-loc-budget","enterprise-status","enterprise-fleet-policy","enterprise-operations"]`
  - `evidence`: pending

## 6. E2 — Measured Performance and Optional Decisions

- [ ] `HFS-E-0010` Accept the reproducible scale and competitor benchmark protocol.
  - `kind`: milestone gate
  - `execution_mode`: master_only
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"Master-only integration and evidence reconciliation; no product or validation-runner implementation","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1200,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0001, HFS-E-0002, HFS-E-0048, HFS-E-0049, HFS-E-0065, HFS-E-0066, HFS-E-0050]`
  - `owned_paths`: `Artifacts/enterprise/evidence/HFS-E-0010/**`
  - `deliverable`: integrated preregistration, workload/competitor adapter, statistical, security-overhead, and reporting protocol
  - `acceptance`: Master freezes fairness, correctness prerequisites, randomized blocks, repetition/failure-identity counts, paired bootstrap rules, public evidence schemas, all required topologies, and the exact common/governance/LUKS2 thresholds before performance implementation is accepted
  - `validation`: `["item-loc-budget","enterprise-benchmark-protocol","enterprise-benchmark-workloads","enterprise-benchmark"]`
  - `evidence`: pending

- [ ] `HFS-E-0011` Accept mandatory scale-out data and control-path optimization.
  - `kind`: milestone gate
  - `execution_mode`: master_only
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"Master-only integration and evidence reconciliation; no product or validation-runner implementation","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1200,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0001, HFS-E-0005, HFS-E-0006, HFS-E-0010, HFS-E-0051, HFS-E-0052, HFS-E-0053, HFS-E-0054, HFS-E-0055, HFS-E-0056]`
  - `owned_paths`: `Artifacts/enterprise/evidence/HFS-E-0011/**`
  - `deliverable`: integrated control, I/O, hedging, EC, repair scheduling, correctness, resource, and performance manifest
  - `acceptance`: Master proves one unchanged semantic implementation, bounded memory/fanout/retry amplification, Community non-regression, frozen scale SLOs, and foreground p99 protection under repair
  - `validation`: `["item-loc-budget","enterprise-control-performance","enterprise-io-performance","enterprise-hedged-performance","enterprise-ec-performance","enterprise-repair-performance","enterprise-performance","@community-final-registry"]`
  - `evidence`: pending

- [ ] `HFS-E-0012` Decide optional scale fast-path admission from measurements.
  - `kind`: measured decision
  - `execution_mode`: master_only
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"Master-only measured decision and structural mini-DAG activation","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":2200,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0001, HFS-E-0011]`
  - `owned_paths`: `Docs/HarnessFS_Enterprise_Blueprint.md`, `Docs/private/enterprise/decisions/HFS-E-0012/**`, `Artifacts/execution/blueprint_state.yaml`, `Artifacts/enterprise/execution/id_reservations.yaml`, `Artifacts/enterprise/evidence/HFS-E-0012/**`
  - `deliverable`: evidence-backed implement-or-defer decisions for RDMA, SPDK, kernel client, metadata partitioning, or another measured bottleneck
  - `acceptance`: every candidate has reproducible bottleneck, risk, cost, threshold, rollback, and explicit decision evidence; admitted work is activated only as the §1.3 contract/implementation/validation/gate mini-DAG with IDs from `HFS-E-0068`, and absence of evidence is not a decision
  - `validation`: `["item-loc-budget","enterprise-performance","enterprise-benchmark"]`
  - `evidence`: pending

- [ ] `HFS-E-0013` Decide optional future advanced-security admission.
  - `kind`: measured decision
  - `execution_mode`: master_only
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"Master-only threat/control decision and structural mini-DAG activation","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":2600,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0001, HFS-E-0007, HFS-E-0008]`
  - `owned_paths`: `Docs/HarnessFS_Enterprise_Blueprint.md`, `Docs/private/enterprise/decisions/HFS-E-0013/**`, `Artifacts/execution/blueprint_state.yaml`, `Artifacts/enterprise/execution/id_reservations.yaml`, `Artifacts/enterprise/evidence/HFS-E-0013/**`
  - `deliverable`: evidence-backed decisions for deployment-layer LUKS2/KMS/HSM, validated FIPS mode, identity federation, WORM, or another reviewed control gap
  - `acceptance`: each candidate defines trust/key/recovery/performance/failure/migration/negative-test contracts; admitted work uses only the §1.3 bounded mini-DAG, never changes HarnessFS formats or claims native per-object encryption, and cannot make existing-data recovery depend on entitlement availability
  - `validation`: `["item-loc-budget","enterprise-rbac","enterprise-audit"]`
  - `evidence`: pending

## 7. Enterprise Release Gates

- [ ] `HFS-E-0014` Rerun the complete Community registry on Enterprise artifacts.
  - `kind`: release gate
  - `execution_mode`: master_only
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"Master-only integration and evidence reconciliation; no product or validation-runner implementation","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1400,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0001, HFS-E-0002, HFS-E-0003, HFS-E-0004, HFS-E-0005, HFS-E-0006, HFS-E-0007, HFS-E-0008, HFS-E-0009, HFS-E-0011, HFS-E-0012, HFS-E-0013]`
  - `owned_paths`: `Artifacts/enterprise/evidence/HFS-E-0014/**`
  - `deliverable`: fresh exact Community-registry rerun manifest for final integrated Enterprise artifacts on two-, three-, and four-node topologies
  - `acceptance`: Master uses every imported argv, environment, fixture, oracle, artifact rule, coverage case, and threshold unchanged with private features disabled and enabled where applicable; cached Community evidence and Enterprise substitutes fail
  - `validation`: `["item-loc-budget","@community-final-registry","enterprise-private-build","enterprise-boundary","@enterprise-option-followups"]`
  - `evidence`: pending

- [ ] `HFS-E-0015` Prove two-domain raid6 durability with five voters.
  - `kind`: release gate
  - `execution_mode`: master_only
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"Master-only integration and evidence reconciliation; no product or validation-runner implementation","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1000,"max_exclusive":5000}`
  - `design_ref`: §12.2 gate 4
  - `depends_on`: `[HFS-E-0001, HFS-E-0004, HFS-E-0005, HFS-E-0006]`
  - `owned_paths`: `Artifacts/enterprise/evidence/HFS-E-0015/**`
  - `deliverable`: five-voter raid6 two-independent-domain-loss evidence manifest
  - `acceptance`: on every advertised five-voter topology, each eligible independent-domain pair leaves committed objects byte-identical/readable where quorum and k shards remain, fences the minority, freezes publication until protection returns, and repairs idempotently
  - `validation`: `["item-loc-budget","enterprise-five-voter","enterprise-topology","enterprise-lifecycle","@community-final-registry"]`
  - `evidence`: pending

- [ ] `HFS-E-0016` Prove real-hardware scale, lifecycle, and failure behavior.
  - `kind`: release gate
  - `execution_mode`: master_only
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"Master-only integration and evidence reconciliation; no product or validation-runner implementation","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1800,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0001, HFS-E-0015, HFS-E-0006, HFS-E-0009, HFS-E-0011, HFS-E-0012]`
  - `owned_paths`: `Artifacts/enterprise/evidence/HFS-E-0016/**`
  - `deliverable`: exact-5, exact-6, exact-8, at-least-16, and `N_validated` real-hardware manifest plus exhaustive integer-range evidence
  - `acceptance`: model/property evidence exhausts 5 through `N_validated`; every required physical lane covers lifecycle, voter/domain faults, workload during repair, upgrade/rollback, and state reporting, while the maximum lane proves admission and mutation-free `N_validated+1` rejection
  - `validation`: `["item-loc-budget","enterprise-entitlement","enterprise-five-voter","enterprise-topology","enterprise-lifecycle","enterprise-operations","enterprise-performance","@HFS-E-0012-followups"]`
  - `evidence`: pending

- [ ] `HFS-E-0017` Prove mandatory governance and security, including negative paths.
  - `kind`: release gate
  - `execution_mode`: master_only
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"Master-only integration and evidence reconciliation; no product or validation-runner implementation","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1400,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0001, HFS-E-0008, HFS-E-0009, HFS-E-0013]`
  - `owned_paths`: `Artifacts/enterprise/evidence/HFS-E-0017/**`
  - `deliverable`: integrated RBAC, approval, break-glass, audit-integrity, secret-handling, and admitted advanced-security evidence
  - `acceptance`: all allow and deny, stale/revoked/cross-scope/replay/expiry/tamper/partition/restore/upgrade/failover cases satisfy their declared contract; mandatory controls pass when all options defer, and admitted key paths preserve existing-data recovery through entitlement/service outage
  - `validation`: `["item-loc-budget","enterprise-rbac","enterprise-audit","enterprise-operations","@HFS-E-0013-followups"]`
  - `evidence`: pending

- [ ] `HFS-E-0018` Publish reproducible real competitor A/B results.
  - `kind`: release gate
  - `execution_mode`: master_only
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"Master-authored public-safe benchmark report and content-addressed evidence manifest","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":2600,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0001, HFS-E-0010, HFS-E-0011, HFS-E-0012, HFS-E-0013, HFS-E-0014, HFS-E-0016, HFS-E-0017]`
  - `owned_paths`: `Docs/releases/enterprise-benchmarks/**`, `Artifacts/enterprise/evidence/HFS-E-0018/**`
  - `deliverable`: signed public-safe method, raw/config/command/analysis retrieval manifest, and honest A/B report against local NVMe, NFSv4.2, BeeGFS, and CephFS
  - `acceptance`: correctness precedes performance; all preregistered cells, repetitions, failure identities, bootstrap intervals, ties, losses, exclusions, security overhead, raw retrieval digests, and scoped claims are published without cherry-picking or closed implementation leakage
  - `validation`: `["item-loc-budget","enterprise-benchmark","enterprise-performance","@HFS-E-0012-followups","@HFS-E-0013-followups"]`
  - `evidence`: pending

- [ ] `HFS-E-0019` Accept private packaging, provenance, and bidirectional isolation.
  - `kind`: milestone gate
  - `execution_mode`: master_only
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"Master-only integration and evidence reconciliation; no product or validation-runner implementation","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1500,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0001, HFS-E-0002, HFS-E-0003, HFS-E-0009, HFS-E-0014, HFS-E-0017, HFS-E-0018, HFS-E-0057, HFS-E-0058, HFS-E-0059, HFS-E-0060]`
  - `owned_paths`: `Artifacts/enterprise/evidence/HFS-E-0019/**`
  - `deliverable`: integrated package, `N_validated`, EULA/SBOM/provenance, public export, leak-scan, retrieval, continuity, and artifact-shape manifest
  - `acceptance`: Master proves signed install/upgrade/rollback, reproducible public Community independence, safe public benchmark evidence, private source/secret/license isolation, the same `hfsd`/`hfs` product shape, no mandatory new process, and an immutable signed scale ceiling
  - `validation`: `["item-loc-budget","enterprise-package","enterprise-provenance","enterprise-leak-scan","enterprise-release-isolation","@community-final-registry","@enterprise-option-followups"]`
  - `evidence`: pending

- [ ] `HFS-E-0020` Prove functional, performance, security, and validation proper supersets.
  - `kind`: release gate
  - `execution_mode`: master_only
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"Master-only integration and evidence reconciliation; no product or validation-runner implementation","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1300,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0001, HFS-E-0012, HFS-E-0013, HFS-E-0014, HFS-E-0016, HFS-E-0017, HFS-E-0018, HFS-E-0019]`
  - `owned_paths`: `Artifacts/enterprise/evidence/HFS-E-0020/**`
  - `deliverable`: normalized Community-to-Enterprise F/P/S/V delta and inheritance proof
  - `acceptance`: Master independently reconstructs and proves all four proper inclusions, preserves every Community identity/oracle/threshold/negative guarantee, covers every mandatory and admitted delta, matches signed `N_validated`, and proves no inactive candidate was claimed
  - `validation`: `["item-loc-budget","enterprise-superset-lint","@community-final-registry","enterprise-entitlement","enterprise-five-voter","enterprise-topology","enterprise-lifecycle","enterprise-rbac","enterprise-audit","enterprise-operations","enterprise-benchmark","enterprise-performance","enterprise-package","enterprise-leak-scan","enterprise-release-isolation","@enterprise-option-followups"]`
  - `evidence`: pending

- [ ] `HFS-E-0021` Accept the HarnessFS Enterprise release.
  - `kind`: final Master gate
  - `execution_mode`: master_only
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"Master-only integration and evidence reconciliation; no product or validation-runner implementation","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1700,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0001, HFS-E-0015, HFS-E-0012, HFS-E-0013, HFS-E-0014, HFS-E-0016, HFS-E-0017, HFS-E-0018, HFS-E-0019, HFS-E-0020]`
  - `owned_paths`: `Artifacts/enterprise/evidence/HFS-E-0021/**`
  - `deliverable`: signed Enterprise release manifest with final gate ID, structural digest, private package digests, `N_validated`, strict deltas, scale/security/comparison/option evidence, and pre-transition completion surfaces
  - `acceptance`: after terminal drain, Master freshly reruns the exact final registry from the signed package and reconciles all surfaces; it then writes and fsyncs the sole release-manifest candidate, which declares the fixed terminal-reconciliation path/schema but never contains its own LOC-report or reconciliation digest, and freezes without committing the exact normalized manifest-evidence/`[x]`/derived-state patch; the final executor aggregate and independent auditor count both that prepared patch and manifest in this item's complete lineage, after which the auditor durably writes exact generated `Artifacts/enterprise/execution/final_loc_reconciliation.yaml` containing executor/independent-auditor pairs appropriate to each execution mode whose item-ID set equals exactly every current static and dynamically admitted checklist ID with no duplicate, omission, extra ID, waiver, or lineage total at least 5000; only after that record passes may the canonical Master use its provenance-bound acceptance transaction to commit exactly the audited patch bytes (the controller may commit Master-signed bytes atomically but is never the accepting actor), and only the scoped post-state principal then writes the external non-self-referential post-state commit binding the release-manifest, final-reconciliation, and accepted checklist-state digests
  - `validation`: `["item-loc-budget","@enterprise-final-registry","@enterprise-option-followups"]`
  - `evidence`: pending

## 8. Bounded Implementation and Validation Nodes

### 8.1 Private Boundary, Entitlement, and Five Voters

- [ ] `HFS-E-0022` Build the private extension ABI and self-registration boundary.
  - `kind`: implementation infrastructure
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 private build and extension adapter implementing an extern-C compatible boundary without C source","ffi":"versioned C ABI implemented in C++20; fixed-width types, opaque handles, explicit ownership, deterministic errors, and no cross-boundary unwinding"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3200,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0001]`
  - `owned_paths`: `enterprise/build/HFS-E-0022/**`, `enterprise/include/harnessfs_enterprise/spi/HFS-E-0022/**`, `tests/enterprise/HFS-E-0022/**`
  - `deliverable`: private build, capsule-pinned `core_sha`, narrow SPI/ABI adapter, and module self-registration
  - `acceptance`: clean builds link only accepted public interfaces; ABI ownership/version/error rules hold and undeclared shared-core edits or private copies fail
  - `registers_profiles`: `["enterprise-private-build"]`
  - `validation`: `["item-loc-budget"]`
  - `evidence`: pending

- [ ] `HFS-E-0023` Implement strict-superset manifests and boundary lint.
  - `kind`: validation infrastructure
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"Independent Rust build/validation tool and fixtures; never a shipped product process","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4200,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0022]`
  - `owned_paths`: `enterprise/tools/superset/HFS-E-0023/**`, `enterprise/manifests/HFS-E-0023/**`, `tests/enterprise/HFS-E-0023/**`, `Docs/private/enterprise/HFS-E-0023/**`
  - `deliverable`: versioned F/P/S/V schemas plus Community-read-only, license, dependency, and weakening lint
  - `acceptance`: negative fixtures detect deleted/renamed/weakened Community members, profile substitution, private core copies, entitlement in Community fast paths, and public/private license violations
  - `registers_profiles`: `["enterprise-boundary","enterprise-superset-lint"]`
  - `validation`: `["item-loc-budget","enterprise-private-build"]`
  - `evidence`: pending

- [ ] `HFS-E-0024` Implement offline entitlement verification and quorum commit.
  - `kind`: implementation and security
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["c11","cpp20","rust"],"artifact_role":"Memory-safe Rust kernel linked into existing hfsd/hfs through a thin C11 ABI with C++20 integration and item-local tests","ffi":"versioned thin C11 ABI; fixed-width types, opaque handles, explicit ownership, deterministic errors, and no cross-boundary unwinding"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4300,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0002]`
  - `owned_paths`: `enterprise/src/entitlement/HFS-E-0024/**`, `enterprise/rust/entitlement/HFS-E-0024/**`, `enterprise/include/harnessfs_enterprise/entitlement/HFS-E-0024/**`, `tests/enterprise/HFS-E-0024/**`
  - `deliverable`: memory-safe signed-claim verification, versioned C ABI, C++ quorum commit, durable install, and replay protection
  - `acceptance`: valid offline claims commit through metadata quorum; malformed, untrusted, stale, replayed, or mismatched claims fail before edition state changes
  - `registers_profiles`: `["enterprise-entitlement-core"]`
  - `validation`: `["item-loc-budget","enterprise-private-build","enterprise-boundary"]`
  - `evidence`: pending

- [ ] `HFS-E-0025` Enforce signed scale admission and continuity operations.
  - `kind`: implementation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 code linked into the existing hfsd/hfs product plus item-local tests","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3900,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0024]`
  - `owned_paths`: `enterprise/src/membership/admission/HFS-E-0025/**`, `enterprise/include/harnessfs_enterprise/membership/HFS-E-0025/**`, `tests/enterprise/HFS-E-0025/**`
  - `deliverable`: edition-aware net-expansion admission through `N_validated`, mutation-free upper-bound rejection, and continuity classification
  - `acceptance`: every valid target 5 through the signed limit is entitlement-gated; `N_validated+1` rejects before mutation while rejoin/shrink/evacuation/one-for-one replacement remain available
  - `registers_profiles`: `["enterprise-scale-admission"]`
  - `validation`: `["item-loc-budget","enterprise-entitlement-core"]`
  - `evidence`: pending

- [ ] `HFS-E-0026` Exhaust entitlement renewal, outage, and continuity behavior.
  - `kind`: validation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"Independent Rust build/validation tool and fixtures; never a shipped product process","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4200,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0024, HFS-E-0025]`
  - `owned_paths`: `enterprise/tools/entitlement_matrix/HFS-E-0026/**`, `tests/enterprise/HFS-E-0026/**`
  - `deliverable`: deterministic offline install/renewal/expiry/verifier-outage/license-outage/membership/key-continuity matrix
  - `acceptance`: all positive, negative, boundary, restart, and outage cells pass and existing reads/writes/repair/backup/recovery/key access never depend on renewal availability
  - `registers_profiles`: `["enterprise-entitlement"]`
  - `validation`: `["item-loc-budget","enterprise-entitlement-core","enterprise-scale-admission"]`
  - `evidence`: pending

- [ ] `HFS-E-0027` Implement three/five-voter joint-consensus membership.
  - `kind`: implementation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 code linked into the existing hfsd/hfs product plus item-local tests","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4500,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0003]`
  - `owned_paths`: `enterprise/src/raft/membership/HFS-E-0027/**`, `enterprise/include/harnessfs_enterprise/raft/HFS-E-0027/**`, `tests/enterprise/HFS-E-0027/**`
  - `deliverable`: five-voter default, explicit three-voter option, durable joint consensus, and independent-domain validation
  - `acceptance`: membership changes preserve quorum and reject unsafe voter placement or transition histories
  - `registers_profiles`: `["enterprise-five-voter-membership"]`
  - `validation`: `["item-loc-budget","enterprise-entitlement"]`
  - `evidence`: pending

- [ ] `HFS-E-0028` Implement five-voter checkpoint/tail recovery and replacement.
  - `kind`: implementation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 code linked into the existing hfsd/hfs product plus item-local tests","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4700,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0027]`
  - `owned_paths`: `enterprise/src/raft/recovery/HFS-E-0028/**`, `enterprise/include/harnessfs_enterprise/raft/HFS-E-0028/**`, `tests/enterprise/HFS-E-0028/**`
  - `deliverable`: checkpoint-plus-tail restore, identity-safe voter replacement, epoch rotation, and rejoin reconciliation
  - `acceptance`: replacement and recovery preserve committed metadata, imported schemas, fencing, and rollback safety through crashes and supported version skew
  - `registers_profiles`: `["enterprise-five-voter-recovery"]`
  - `validation`: `["item-loc-budget","enterprise-five-voter-membership"]`
  - `evidence`: pending

- [ ] `HFS-E-0029` Prove five-voter failure, skew, and rejoin semantics.
  - `kind`: validation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"Independent Rust build/validation tool and fixtures; never a shipped product process","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4300,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0027, HFS-E-0028]`
  - `owned_paths`: `enterprise/tools/five_voter_fault/HFS-E-0029/**`, `tests/enterprise/HFS-E-0029/**`
  - `deliverable`: deterministic elections, two-loss, minority, replacement, skew, restart, and rejoin fault matrix
  - `acceptance`: all modeled histories preserve committed metadata, never authorize minority mutation, and meet declared recovery behavior
  - `registers_profiles`: `["enterprise-five-voter"]`
  - `validation`: `["item-loc-budget","enterprise-five-voter-membership","enterprise-five-voter-recovery"]`
  - `evidence`: pending

### 8.2 Topology and Lifecycle

- [ ] `HFS-E-0030` Implement bounded-fanout large-cluster PG placement.
  - `kind`: implementation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 code linked into the existing hfsd/hfs product plus item-local tests","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4700,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0003]`
  - `owned_paths`: `enterprise/src/topology/placement/HFS-E-0030/**`, `enterprise/include/harnessfs_enterprise/topology/HFS-E-0030/**`, `tests/enterprise/HFS-E-0030/**`
  - `deliverable`: rotating heterogeneous PG placement, multi-target hosts, one shard per node, and bounded 4+1/4+2 fanout
  - `acceptance`: deterministic maps cover all eligible nodes while respecting failure domains, device weights, policy geometry, and signed membership bounds
  - `registers_profiles`: `["enterprise-pg-placement"]`
  - `validation`: `["item-loc-budget","enterprise-entitlement"]`
  - `evidence`: pending

- [ ] `HFS-E-0031` Implement scale capacity, stranding, and reserve accounting.
  - `kind`: implementation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 code linked into the existing hfsd/hfs product plus item-local tests","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4300,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0030]`
  - `owned_paths`: `enterprise/src/topology/capacity/HFS-E-0031/**`, `enterprise/include/harnessfs_enterprise/topology/HFS-E-0031/**`, `tests/enterprise/HFS-E-0031/**`
  - `deliverable`: heterogeneous water-filling capacity, stranded bytes, per-device admission, and topology-derived repair reserve
  - `acceptance`: reported physical/logical headroom and rejection decisions match certified planner bounds for adversarial capacity distributions
  - `registers_profiles`: `["enterprise-capacity-reserve"]`
  - `validation`: `["item-loc-budget","enterprise-pg-placement"]`
  - `evidence`: pending

- [ ] `HFS-E-0032` Implement large-topology repair-flow certification.
  - `kind`: implementation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 code linked into the existing hfsd/hfs product plus item-local tests","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4800,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0030, HFS-E-0031]`
  - `owned_paths`: `enterprise/src/topology/repair_cert/HFS-E-0032/**`, `enterprise/include/harnessfs_enterprise/topology/HFS-E-0032/**`, `tests/enterprise/HFS-E-0032/**`
  - `deliverable`: placement-equivalence classes, adversarial max-flow cuts, and one/two-domain destination certificates
  - `acceptance`: certificates prove survivor placement, free-byte, reserve, distinct-domain, and destination constraints or return an exact non-certification reason
  - `registers_profiles`: `["enterprise-repair-cert"]`
  - `validation`: `["item-loc-budget","enterprise-pg-placement","enterprise-capacity-reserve"]`
  - `evidence`: pending

- [ ] `HFS-E-0033` Exhaust topology and scale-boundary properties.
  - `kind`: validation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"Independent Rust build/validation tool and fixtures; never a shipped product process","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4400,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0030, HFS-E-0031, HFS-E-0032]`
  - `owned_paths`: `enterprise/tools/topology_matrix/HFS-E-0033/**`, `tests/enterprise/HFS-E-0033/**`
  - `deliverable`: property runner covering every integer 5 through `N_validated` and all lower/upper boundary cases
  - `acceptance`: placement, capacity, reserve, repair certificates, request fanout, admission, rejection, determinism, and malformed-input properties pass
  - `registers_profiles`: `["enterprise-topology"]`
  - `validation`: `["item-loc-budget","enterprise-pg-placement","enterprise-capacity-reserve","enterprise-repair-cert"]`
  - `evidence`: pending

- [ ] `HFS-E-0034` Implement grow and shrink membership transitions.
  - `kind`: implementation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 code linked into the existing hfsd/hfs product plus item-local tests","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3200,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0004, HFS-E-0005]`
  - `owned_paths`: `enterprise/src/lifecycle/membership/resize/HFS-E-0034/**`, `enterprise/include/harnessfs_enterprise/lifecycle/membership/resize/HFS-E-0034/**`, `enterprise/modules/HFS-E-0034/**`, `tests/enterprise/HFS-E-0034/**`
  - `deliverable`: content-addressed grow and shrink plans, joint membership transitions, and a durable resize-resume ledger
  - `acceptance`: positive grow and shrink workflows respect entitlement, topology, quorum, and `N_validated`; topology-bound retries across daemon or leader failure resume idempotently, while stale, replayed, or over-ceiling plans fail before mutation
  - `registers_profiles`: `["enterprise-membership-resize"]`
  - `validation`: `["item-loc-budget","enterprise-five-voter","enterprise-topology"]`
  - `evidence`: pending

- [ ] `HFS-E-0061` Implement drain and evacuation workflows.
  - `kind`: implementation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 code linked into the existing hfsd/hfs product plus item-local tests","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3300,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0034]`
  - `owned_paths`: `enterprise/src/lifecycle/membership/evacuation/HFS-E-0061/**`, `enterprise/include/harnessfs_enterprise/lifecycle/membership/evacuation/HFS-E-0061/**`, `enterprise/modules/HFS-E-0061/**`, `tests/enterprise/HFS-E-0061/**`
  - `deliverable`: bounded drain, shard evacuation, safe `OUT` and retirement transitions, and durable evacuation progress
  - `acceptance`: a healthy drain evacuates every affected shard within frozen resource and reserve bounds before retirement; restart, leader change, stale plan, insufficient destination, and topology-drift cases resume or stop without lost protection or ambiguous membership
  - `registers_profiles`: `["enterprise-membership-evacuation"]`
  - `validation`: `["item-loc-budget","enterprise-membership-resize","enterprise-topology"]`
  - `evidence`: pending

- [ ] `HFS-E-0062` Implement rejoin, replacement, and membership-lifecycle integration.
  - `kind`: implementation and validation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 code linked into the existing hfsd/hfs product plus item-local integration tests","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3500,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0034, HFS-E-0061]`
  - `owned_paths`: `enterprise/src/lifecycle/membership/identity/HFS-E-0062/**`, `enterprise/src/lifecycle/membership/integration/HFS-E-0062.*`, `enterprise/include/harnessfs_enterprise/lifecycle/membership/identity/HFS-E-0062/**`, `enterprise/modules/HFS-E-0062/**`, `tests/enterprise/HFS-E-0062/**`
  - `deliverable`: identity-safe rejoin and one-for-one replacement state machines plus the aggregate membership-lifecycle dispatcher and conformance runner
  - `acceptance`: matching identities rejoin without net expansion, replacements fence the old identity before activation, mismatches fail before mutation, and nonempty resize, drain, evacuation, rejoin, and replacement histories pass together across restart and leader change
  - `registers_profiles`: `["enterprise-membership-lifecycle"]`
  - `validation`: `["item-loc-budget","enterprise-membership-resize","enterprise-membership-evacuation","enterprise-five-voter","enterprise-topology"]`
  - `evidence`: pending

- [ ] `HFS-E-0035` Implement scale relocation and durable movement progress.
  - `kind`: implementation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 code linked into the existing hfsd/hfs product plus item-local tests","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3400,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0005, HFS-E-0062]`
  - `owned_paths`: `enterprise/src/lifecycle/data/relocation/HFS-E-0035/**`, `enterprise/include/harnessfs_enterprise/lifecycle/data/relocation/HFS-E-0035/**`, `enterprise/modules/HFS-E-0035/**`, `tests/enterprise/HFS-E-0035/**`
  - `deliverable`: scale-aware rebalance relocation, verified atomic locator advance, and durable movement progress
  - `acceptance`: eligible generations relocate and verify before locator advance, respect placement and reserve bounds, and resume idempotently after daemon, leader, or membership failure without rewriting manifests or exposing an under-protected generation
  - `registers_profiles`: `["enterprise-data-relocation"]`
  - `validation`: `["item-loc-budget","enterprise-topology","enterprise-membership-lifecycle"]`
  - `evidence`: pending

- [ ] `HFS-E-0063` Implement scale scrub and repair coordination.
  - `kind`: implementation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 code linked into the existing hfsd/hfs product plus item-local tests","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3900,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0035]`
  - `owned_paths`: `enterprise/src/lifecycle/data/repair/HFS-E-0063/**`, `enterprise/include/harnessfs_enterprise/lifecycle/data/repair/HFS-E-0063/**`, `enterprise/modules/HFS-E-0063/**`, `tests/enterprise/HFS-E-0063/**`
  - `deliverable`: scale scrub and damage discovery, verified repair-source selection, bounded reconstruction, and durable repair progress
  - `acceptance`: healthy scrub makes bounded progress, every declared missing or corrupt shard selects only a verified source, repair reconstructs the original root within IO/concurrency/reserve limits, and interrupted work resumes without duplicate or skipped reconstruction
  - `registers_profiles`: `["enterprise-data-repair"]`
  - `validation`: `["item-loc-budget","enterprise-data-relocation","enterprise-topology","enterprise-membership-lifecycle"]`
  - `evidence`: pending

- [ ] `HFS-E-0064` Implement proof-gated scale GC and data-lifecycle integration.
  - `kind`: implementation and validation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 code linked into the existing hfsd/hfs product plus item-local integration tests","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3600,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0035, HFS-E-0063]`
  - `owned_paths`: `enterprise/src/lifecycle/data/gc/HFS-E-0064/**`, `enterprise/src/lifecycle/data/integration/HFS-E-0064.*`, `enterprise/include/harnessfs_enterprise/lifecycle/data/gc/HFS-E-0064/**`, `enterprise/modules/HFS-E-0064/**`, `tests/enterprise/HFS-E-0064/**`
  - `deliverable`: proof-gated GC intents and deletion receipts plus shared background priority, throttling, and aggregate data-lifecycle conformance
  - `acceptance`: only positively proven unreachable generations are deleted after pins and grace, interrupted intents converge without double deletion, and integrated relocation, scrub, repair, and GC work stays restart-idempotent, foreground-p99 aware, reserve-safe, and live under available resources
  - `registers_profiles`: `["enterprise-data-lifecycle"]`
  - `validation`: `["item-loc-budget","enterprise-data-relocation","enterprise-data-repair","enterprise-membership-lifecycle","enterprise-topology"]`
  - `evidence`: pending

- [ ] `HFS-E-0036` Implement scale snapshot, backup, and restore orchestration.
  - `kind`: implementation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 code linked into the existing hfsd/hfs product plus item-local tests","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4400,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0062, HFS-E-0064]`
  - `owned_paths`: `enterprise/src/lifecycle/recovery/HFS-E-0036/**`, `enterprise/include/harnessfs_enterprise/lifecycle/HFS-E-0036/**`, `tests/enterprise/HFS-E-0036/**`
  - `deliverable`: large-cluster snapshot retention, incremental backup, verified restore, and membership-safe recovery coordination
  - `acceptance`: backups/restores verify every root, retain low priority, rotate epochs and keys where required, and resume safely after failures
  - `registers_profiles`: `["enterprise-scale-recovery"]`
  - `validation`: `["item-loc-budget","enterprise-membership-lifecycle","enterprise-data-lifecycle"]`
  - `evidence`: pending

- [ ] `HFS-E-0037` Implement Enterprise upgrade, rollback, and state retirement.
  - `kind`: implementation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 code linked into the existing hfsd/hfs product plus item-local tests","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4700,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0062, HFS-E-0036]`
  - `owned_paths`: `enterprise/src/lifecycle/upgrade/HFS-E-0037/**`, `enterprise/include/harnessfs_enterprise/lifecycle/HFS-E-0037/**`, `tests/enterprise/HFS-E-0037/**`
  - `deliverable`: supported-minor rolling upgrade/rollback plus plan-first export and retirement of all Enterprise-only state
  - `acceptance`: version skew preserves quorum/data semantics; Community downgrade is impossible until a verified manifest proves no Enterprise-only state remains
  - `registers_profiles`: `["enterprise-upgrade-retirement"]`
  - `validation`: `["item-loc-budget","enterprise-membership-lifecycle","enterprise-scale-recovery"]`
  - `evidence`: pending

- [ ] `HFS-E-0038` Prove lifecycle crash, compatibility, and downgrade behavior.
  - `kind`: validation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"Independent Rust build/validation tool and fixtures; never a shipped product process","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4600,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0062, HFS-E-0064, HFS-E-0036, HFS-E-0037]`
  - `owned_paths`: `enterprise/tools/lifecycle_fault/HFS-E-0038/**`, `tests/enterprise/HFS-E-0038/**`
  - `deliverable`: bounded crash/restart/failover/upgrade/rollback/restore/retirement matrix
  - `acceptance`: every cut point resumes or rolls back idempotently, preserves Community semantics and repair reserve, and enforces safe retirement before downgrade
  - `registers_profiles`: `["enterprise-lifecycle"]`
  - `validation`: `["item-loc-budget","enterprise-membership-lifecycle","enterprise-data-lifecycle","enterprise-scale-recovery","enterprise-upgrade-retirement"]`
  - `evidence`: pending

### 8.3 Governance, Audit, and Operations

- [ ] `HFS-E-0039` Implement scoped RBAC and service identities.
  - `kind`: implementation and security
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["c11","cpp20","rust"],"artifact_role":"Memory-safe Rust kernel linked into existing hfsd/hfs through a thin C11 ABI with C++20 integration and item-local tests","ffi":"versioned thin C11 ABI; fixed-width types, opaque handles, explicit ownership, deterministic errors, and no cross-boundary unwinding"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4700,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0003]`
  - `owned_paths`: `enterprise/src/governance/rbac/HFS-E-0039/**`, `enterprise/rust/governance/HFS-E-0039/**`, `enterprise/include/harnessfs_enterprise/governance/HFS-E-0039/**`, `tests/enterprise/HFS-E-0039/**`
  - `deliverable`: memory-safe deny-by-default role/scope/service-identity policy kernel with C++ control integration
  - `acceptance`: all control operations map to explicit scopes and fail closed for missing, stale, revoked, cross-scope, or malformed authority
  - `registers_profiles`: `["enterprise-rbac-core"]`
  - `validation`: `["item-loc-budget","enterprise-entitlement","enterprise-boundary"]`
  - `evidence`: pending

- [ ] `HFS-E-0040` Implement approval, separation-of-duties, and break-glass.
  - `kind`: implementation and security
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 code linked into the existing hfsd/hfs product plus item-local tests","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4300,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0039]`
  - `owned_paths`: `enterprise/src/governance/approval/HFS-E-0040/**`, `enterprise/include/harnessfs_enterprise/governance/HFS-E-0040/**`, `tests/enterprise/HFS-E-0040/**`
  - `deliverable`: identity-bound two-person destructive/quorum-recovery approval, self-approval rejection, and time-bounded break-glass
  - `acceptance`: approval plans are quorum committed, content-addressed, non-replayable, expiration-safe, separately audited, and enforce role separation
  - `registers_profiles`: `["enterprise-approval"]`
  - `validation`: `["item-loc-budget","enterprise-rbac-core"]`
  - `evidence`: pending

- [ ] `HFS-E-0041` Prove the complete governance authorization matrix.
  - `kind`: validation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"Independent Rust build/validation tool and fixtures; never a shipped product process","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4200,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0039, HFS-E-0040]`
  - `owned_paths`: `enterprise/tools/rbac_matrix/HFS-E-0041/**`, `tests/enterprise/HFS-E-0041/**`
  - `deliverable`: positive/negative role, scope, service-identity, approval, break-glass, expiry, replay, and partition matrix
  - `acceptance`: every allowed operation succeeds and every forbidden authority fails before mutation without weakening Community POSIX ACL or capability behavior
  - `registers_profiles`: `["enterprise-rbac"]`
  - `validation`: `["item-loc-budget","enterprise-rbac-core","enterprise-approval"]`
  - `evidence`: pending

- [ ] `HFS-E-0042` Implement the memory-safe audit event and cryptographic-chain core.
  - `kind`: implementation and security
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"Memory-safe Rust audit kernel statically linked into existing hfsd/hfs; no product process","ffi":"versioned C ABI implemented in Rust; fixed-width types, opaque handles, explicit ownership, deterministic errors, and no cross-boundary unwinding"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3300,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0007]`
  - `owned_paths`: `enterprise/rust/audit/chain/HFS-E-0042/**`, `enterprise/include/harnessfs_enterprise/audit/chain/HFS-E-0042/**`, `enterprise/modules/HFS-E-0042/**`, `tests/enterprise/HFS-E-0042/**`
  - `deliverable`: versioned audit-event schema, secret-safe canonical serialization, sequence/hash/signature chain kernel, verifier, and thin C ABI
  - `acceptance`: canonical actor/intent/plan/scope/decision/result/term/sequence/time events sign and verify deterministically; malformed, reordered, replayed, panic/unwind, mixed-version, ownership, concurrency, and payload/secret-leak fixtures fail closed at the ABI
  - `registers_profiles`: `["enterprise-audit-chain-core"]`
  - `validation`: `["item-loc-budget","enterprise-rbac","enterprise-boundary"]`
  - `evidence`: pending

- [ ] `HFS-E-0067` Integrate audit sequencing and anchors with metadata quorum.
  - `kind`: implementation and security
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 metadata-quorum integration consuming the accepted Rust audit kernel through its versioned C ABI","ffi":"C ABI consumer only; fixed-width types, opaque handles, explicit ownership, deterministic errors, and no cross-boundary unwinding"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3000,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0004, HFS-E-0042]`
  - `owned_paths`: `enterprise/src/audit/anchor/HFS-E-0067/**`, `enterprise/include/harnessfs_enterprise/audit/anchor/HFS-E-0067/**`, `enterprise/modules/HFS-E-0067/**`, `tests/enterprise/HFS-E-0067/**`
  - `deliverable`: metadata-quorum transaction integration assigning committed term and sequence and persisting verifiable audit-chain anchors
  - `acceptance`: successful policy and operation events receive one quorum-committed monotonic sequence and anchor; crash, leader change, lost reply, stale term, duplicate request, malformed ABI result, and mixed-version cases neither lose nor fork an accepted anchor and cannot acknowledge an unanchored mutation
  - `registers_profiles`: `["enterprise-audit-chain"]`
  - `validation`: `["item-loc-budget","enterprise-audit-chain-core","enterprise-five-voter","enterprise-boundary"]`
  - `evidence`: pending

- [ ] `HFS-E-0043` Implement audit retention, export, and offline verification.
  - `kind`: implementation and security
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["c11","cpp20","rust"],"artifact_role":"C++20 audit export integration plus independent Rust verifier; verifier is not a product process","ffi":"versioned thin C11 ABI; fixed-width types, opaque handles, explicit ownership, deterministic errors, and no cross-boundary unwinding"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4700,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0067]`
  - `owned_paths`: `enterprise/src/audit/export/HFS-E-0043/**`, `enterprise/tools/audit_verify/HFS-E-0043/**`, `enterprise/include/harnessfs_enterprise/audit/HFS-E-0043/**`, `tests/enterprise/HFS-E-0043/**`
  - `deliverable`: retention, gap-safe export, redaction, offline verifier, and verifiable support bundles
  - `acceptance`: independent verification detects missing/reordered/altered records, validates anchors and redactions, and exposes no credentials or customer payload
  - `registers_profiles`: `["enterprise-audit-export"]`
  - `validation`: `["item-loc-budget","enterprise-audit-chain"]`
  - `evidence`: pending

- [ ] `HFS-E-0044` Prove audit tamper, sink, failover, and redaction behavior.
  - `kind`: validation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"Independent Rust build/validation tool and fixtures; never a shipped product process","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4200,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0067, HFS-E-0043]`
  - `owned_paths`: `enterprise/tools/audit_fault/HFS-E-0044/**`, `tests/enterprise/HFS-E-0044/**`
  - `deliverable`: alter/delete/truncate/reorder/replay/lost-sink/leader-change/clock-skew/redaction matrix
  - `acceptance`: every injected fault is detected or follows its declared availability contract and no secret/payload material enters evidence
  - `registers_profiles`: `["enterprise-audit"]`
  - `validation`: `["item-loc-budget","enterprise-audit-chain","enterprise-audit-export"]`
  - `evidence`: pending

- [ ] `HFS-E-0045` Implement enterprise status and explain surfaces.
  - `kind`: implementation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 code linked into the existing hfsd/hfs product plus item-local tests","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3900,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0004, HFS-E-0005, HFS-E-0006]`
  - `owned_paths`: `enterprise/src/operations/status/HFS-E-0045/**`, `enterprise/include/harnessfs_enterprise/operations/HFS-E-0045/**`, `tests/enterprise/HFS-E-0045/**`
  - `deliverable`: one-screen status/explain with `N_validated`, scale headroom, exact next-failure, quorum, repair, reserve, and p99 states
  - `acceptance`: output is stable, bounded, truthful, topology-certified, and explicitly explains mutation-free upper-bound rejection
  - `registers_profiles`: `["enterprise-status"]`
  - `validation`: `["item-loc-budget","enterprise-five-voter","enterprise-topology","enterprise-lifecycle"]`
  - `evidence`: pending

- [ ] `HFS-E-0046` Implement fleet policy, compliance, and canary operations.
  - `kind`: implementation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 code linked into the existing hfsd/hfs product plus item-local tests","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4600,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0006, HFS-E-0007, HFS-E-0008, HFS-E-0045]`
  - `owned_paths`: `enterprise/src/operations/fleet/HFS-E-0046/**`, `enterprise/include/harnessfs_enterprise/operations/HFS-E-0046/**`, `tests/enterprise/HFS-E-0046/**`
  - `deliverable`: declarative fleet policy, compliance evaluation, canary upgrade rings, and auditable remediation plans
  - `acceptance`: operations are idempotent, plan-first, role/approval checked, audit chained, and stop safely on topology, health, or compatibility drift
  - `registers_profiles`: `["enterprise-fleet-policy"]`
  - `validation`: `["item-loc-budget","enterprise-lifecycle","enterprise-rbac","enterprise-audit","enterprise-status"]`
  - `evidence`: pending

- [ ] `HFS-E-0047` Prove diagnostics, support, and CLI fleet workflows.
  - `kind`: validation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"Independent Rust build/validation tool and fixtures; never a shipped product process","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4400,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0008, HFS-E-0045, HFS-E-0046]`
  - `owned_paths`: `enterprise/tools/operations_e2e/HFS-E-0047/**`, `tests/enterprise/HFS-E-0047/**`, `Docs/private/enterprise/HFS-E-0047/**`
  - `deliverable`: clean end-to-end init/license/grow/policy/repair/upgrade/audit/support/diagnostic workflow runner
  - `acceptance`: all commands preserve the single daemon/CLI product shape, bounded outputs, identity-safe plans, authorization, audit, and recovery behavior
  - `registers_profiles`: `["enterprise-operations"]`
  - `validation`: `["item-loc-budget","enterprise-audit","enterprise-status","enterprise-fleet-policy"]`
  - `evidence`: pending

### 8.4 Benchmark and Mandatory Performance

- [ ] `HFS-E-0048` Implement benchmark preregistration and randomized scheduling.
  - `kind`: validation infrastructure
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"Independent Rust build/validation tool and fixtures; never a shipped product process","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4500,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0002]`
  - `owned_paths`: `benchmarks/enterprise/protocol/HFS-E-0048/**`, `tests/enterprise/HFS-E-0048/**`, `Docs/private/enterprise/HFS-E-0048/**`
  - `deliverable`: immutable inventory, fairness, durability/cache/tuning, cell enumeration, randomized block, repetition, and failure-identity protocol
  - `acceptance`: the protocol freezes every required 2/3/4, 5/6/8, at-least-16, and `N_validated` cell plus thresholds before results exist
  - `registers_profiles`: `["enterprise-benchmark-protocol"]`
  - `validation`: `["item-loc-budget","enterprise-private-build","enterprise-boundary"]`
  - `evidence`: pending

- [ ] `HFS-E-0049` Implement the benchmark workload corpus.
  - `kind`: validation infrastructure
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"Independent Rust build/validation tool and fixtures; never a shipped product process","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3000,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0048]`
  - `owned_paths`: `benchmarks/enterprise/workloads/HFS-E-0049/**`, `tests/enterprise/HFS-E-0049/**`
  - `deliverable`: content-verifying Git, archive, dataset, checkpoint, log, and metadata workload definitions with one stable result schema
  - `acceptance`: every workload has deterministic setup, correctness, durability, cache, operation-mix, completion, and cleanup oracles and emits system-neutral records; malformed or incomplete fixtures fail before execution
  - `registers_profiles`: `["enterprise-benchmark-workload-corpus"]`
  - `validation`: `["item-loc-budget","enterprise-benchmark-protocol"]`
  - `evidence`: pending

- [ ] `HFS-E-0065` Implement HarnessFS and competitor system adapters.
  - `kind`: validation infrastructure
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"Independent Rust benchmark adapters and fixtures; never a shipped product process","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3800,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0048, HFS-E-0049]`
  - `owned_paths`: `benchmarks/enterprise/adapters/systems/HFS-E-0065/**`, `tests/enterprise/HFS-E-0065/**`
  - `deliverable`: HarnessFS, local-NVMe, NFSv4.2, BeeGFS, and CephFS launch, configuration, durability, cache, and resource-equivalence adapters without workload or fault scheduling
  - `acceptance`: adapters pin versions and comparable protection, durability, cache, tuning, CPU, memory, network, and storage policy; unsupported or unverifiable equivalence fails closed and no adapter hides a failed run
  - `registers_profiles`: `["enterprise-benchmark-system-adapters"]`
  - `validation`: `["item-loc-budget","enterprise-benchmark-protocol","enterprise-benchmark-workload-corpus"]`
  - `evidence`: pending

- [ ] `HFS-E-0066` Implement degraded, repair, and recovery benchmark orchestration.
  - `kind`: validation infrastructure
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"Independent Rust benchmark scenario orchestrator and fixtures; never a shipped product process","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3400,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0049, HFS-E-0065]`
  - `owned_paths`: `benchmarks/enterprise/scenarios/HFS-E-0066/**`, `benchmarks/enterprise/adapters/integration/HFS-E-0066.*`, `tests/enterprise/HFS-E-0066/**`
  - `deliverable`: healthy, degraded, repair, and recovery identity scheduler, immutable failed-run ledger, and aggregate workload/system runner
  - `acceptance`: preregistered failure identities and cache states execute without selective retry or result loss, recovery correctness precedes metrics, every attempted cell has a durable outcome, and workload plus system records reconcile exactly
  - `registers_profiles`: `["enterprise-benchmark-workloads"]`
  - `validation`: `["item-loc-budget","enterprise-benchmark-protocol","enterprise-benchmark-workload-corpus","enterprise-benchmark-system-adapters"]`
  - `evidence`: pending

- [ ] `HFS-E-0050` Implement independent benchmark analysis and report verification.
  - `kind`: validation infrastructure
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"Independent Rust build/validation tool and fixtures; never a shipped product process","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4700,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0048, HFS-E-0066]`
  - `owned_paths`: `benchmarks/enterprise/analysis/HFS-E-0050/**`, `tests/enterprise/HFS-E-0050/**`, `Docs/private/enterprise/HFS-E-0050/**`
  - `deliverable`: paired bootstrap, tie/inconclusive, superiority, non-regression, security-overhead, completeness, retrieval, and public-claim verifier
  - `acceptance`: independent recomputation enforces all frozen intervals/thresholds, detects missing/cherry-picked cells, and proves every published sentence from content-addressed safe evidence
  - `registers_profiles`: `["enterprise-benchmark"]`
  - `validation`: `["item-loc-budget","enterprise-benchmark-protocol","enterprise-benchmark-workloads"]`
  - `evidence`: pending

- [ ] `HFS-E-0051` Optimize metadata/control queues and placement lookup.
  - `kind`: optimization
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 code linked into the existing hfsd/hfs product plus item-local tests","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4700,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0005, HFS-E-0006, HFS-E-0010, HFS-E-0022]`
  - `owned_paths`: `enterprise/src/performance/control/HFS-E-0051/**`, `enterprise/modules/HFS-E-0051/**`, `tests/enterprise/HFS-E-0051/**`, `benchmarks/enterprise/cases/HFS-E-0051/**`
  - `deliverable`: bounded metadata/control batching, credit scheduling, cache lookup, and placement resolution
  - `acceptance`: correctness and overload behavior remain unchanged while frozen latency/CPU/throughput gates pass without unbounded allocation
  - `registers_profiles`: `["enterprise-control-performance"]`
  - `validation`: `["item-loc-budget","extension-control-spi","enterprise-topology","enterprise-lifecycle","enterprise-benchmark"]`
  - `evidence`: pending

- [ ] `HFS-E-0052` Optimize bounded data I/O submission and buffers.
  - `kind`: optimization
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 code linked into the existing hfsd/hfs product plus item-local tests","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4700,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0005, HFS-E-0006, HFS-E-0010, HFS-E-0022]`
  - `owned_paths`: `enterprise/src/performance/io/HFS-E-0052/**`, `enterprise/modules/HFS-E-0052/**`, `tests/enterprise/HFS-E-0052/**`, `benchmarks/enterprise/cases/HFS-E-0052/**`
  - `deliverable`: bounded buffer pools, batched submission/completion, transport queues, and backpressure
  - `acceptance`: data correctness, checksums, timeout/credit semantics, and resource bounds pass with frozen throughput and tail-latency gains
  - `registers_profiles`: `["enterprise-io-performance"]`
  - `validation`: `["item-loc-budget","extension-io-spi","enterprise-topology","enterprise-lifecycle","enterprise-benchmark"]`
  - `evidence`: pending

- [ ] `HFS-E-0053` Optimize bounded adaptive hedged reads.
  - `kind`: optimization
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 code linked into the existing hfsd/hfs product plus item-local tests","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4100,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0005, HFS-E-0022, HFS-E-0052]`
  - `owned_paths`: `enterprise/src/performance/hedged/HFS-E-0053/**`, `enterprise/modules/HFS-E-0053/**`, `tests/enterprise/HFS-E-0053/**`, `benchmarks/enterprise/cases/HFS-E-0053/**`
  - `deliverable`: bounded duplicate verified HOT/COLD reads with adaptive tail policy
  - `acceptance`: tail latency improves under preregistered faults without returning unverified/stale data or exceeding amplification, memory, or request budgets
  - `registers_profiles`: `["enterprise-hedged-performance"]`
  - `validation`: `["item-loc-budget","extension-io-spi","enterprise-topology","enterprise-io-performance"]`
  - `evidence`: pending

- [ ] `HFS-E-0054` Optimize EC submission and parallel recovery I/O.
  - `kind`: optimization
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 code linked into the existing hfsd/hfs product plus item-local tests","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4300,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0005, HFS-E-0022, HFS-E-0052]`
  - `owned_paths`: `enterprise/src/performance/ec/HFS-E-0054/**`, `enterprise/modules/HFS-E-0054/**`, `tests/enterprise/HFS-E-0054/**`, `benchmarks/enterprise/cases/HFS-E-0054/**`
  - `deliverable`: batched EC submission, verified shard selection, and bounded parallel recovery
  - `acceptance`: codec/receipt semantics remain identical while CPU, network, amplification, throughput, and tail gates pass
  - `registers_profiles`: `["enterprise-ec-performance"]`
  - `validation`: `["item-loc-budget","extension-io-spi","enterprise-topology","enterprise-io-performance"]`
  - `evidence`: pending

- [ ] `HFS-E-0055` Optimize repair scheduling and foreground-p99 backoff.
  - `kind`: optimization
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"C++20 code linked into the existing hfsd/hfs product plus item-local tests","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4500,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0006, HFS-E-0022, HFS-E-0051, HFS-E-0052]`
  - `owned_paths`: `enterprise/src/performance/repair/HFS-E-0055/**`, `enterprise/modules/HFS-E-0055/**`, `tests/enterprise/HFS-E-0055/**`, `benchmarks/enterprise/cases/HFS-E-0055/**`
  - `deliverable`: resource-leased repair scheduling, priority, progress, and foreground-latency feedback
  - `acceptance`: repair converges within frozen bounds, never consumes publication reserve, and backs off before violating foreground p99/resource limits
  - `registers_profiles`: `["enterprise-repair-performance"]`
  - `validation`: `["item-loc-budget","extension-repair-spi","enterprise-lifecycle","enterprise-control-performance","enterprise-io-performance"]`
  - `evidence`: pending

- [ ] `HFS-E-0056` Prove integrated performance correctness and resource bounds.
  - `kind`: validation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"Independent Rust build/validation tool and fixtures; never a shipped product process","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4600,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0010, HFS-E-0051, HFS-E-0052, HFS-E-0053, HFS-E-0054, HFS-E-0055]`
  - `owned_paths`: `enterprise/tools/performance_matrix/HFS-E-0056/**`, `tests/enterprise/HFS-E-0056/**`, `benchmarks/enterprise/cases/HFS-E-0056/**`
  - `deliverable`: correctness/fault/resource/non-regression/scale performance matrix across every mandatory optimized path
  - `acceptance`: all semantic, failure, bounded-resource, amplification, Community ratio, scale SLO, rebuild, and repair-p99 oracles pass together
  - `registers_profiles`: `["enterprise-performance"]`
  - `validation`: `["item-loc-budget","enterprise-benchmark","enterprise-control-performance","enterprise-io-performance","enterprise-hedged-performance","enterprise-ec-performance","enterprise-repair-performance","@community-final-registry"]`
  - `evidence`: pending

### 8.5 Packaging, Provenance, and Isolation

- [ ] `HFS-E-0057` Build and qualify signed private packages.
  - `kind`: packaging and validation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"Build-time Rust packaging/provenance tool, declarative package inputs, and tests; never a product process","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4700,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0002, HFS-E-0003, HFS-E-0009, HFS-E-0014, HFS-E-0017, HFS-E-0018]`
  - `owned_paths`: `packaging/enterprise/HFS-E-0057/**`, `tests/enterprise/HFS-E-0057/**`
  - `deliverable`: reproducible signed private package, offline install, upgrade, rollback, uninstall, and signed `N_validated`
  - `acceptance`: two clean package builds match; signature/install/entitlement/scale-boundary/upgrade/rollback/uninstall and Community continuity pass
  - `registers_profiles`: `["enterprise-package"]`
  - `validation`: `["item-loc-budget","enterprise-private-build","enterprise-entitlement","enterprise-operations","@community-final-registry","@enterprise-option-followups"]`
  - `evidence`: pending

- [ ] `HFS-E-0058` Generate private EULA, SBOM, provenance, and artifact-shape inventory.
  - `kind`: packaging and validation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"Build-time Rust packaging/provenance tool, declarative package inputs, and tests; never a product process","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4000,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0057]`
  - `owned_paths`: `packaging/enterprise/provenance/HFS-E-0058/**`, `enterprise/tools/provenance/HFS-E-0058/**`, `tests/enterprise/HFS-E-0058/**`, `Docs/private/enterprise/HFS-E-0058/**`
  - `deliverable`: EULA, internal SPDX SBOM, signed provenance, license obligations, and shipped executable/process inventory
  - `acceptance`: every shipped component/source obligation is attributable and the only product executable surface remains existing `hfsd` modes plus `hfs`, with no mandatory daemon/agent/sidecar/web service
  - `registers_profiles`: `["enterprise-provenance"]`
  - `validation`: `["item-loc-budget","enterprise-package"]`
  - `evidence`: pending

- [ ] `HFS-E-0059` Implement bidirectional public/private leak scanning.
  - `kind`: validation infrastructure
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"Independent Rust build/validation tool and fixtures; never a shipped product process","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4500,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0002, HFS-E-0018, HFS-E-0057, HFS-E-0058]`
  - `owned_paths`: `enterprise/tools/leak_scan/HFS-E-0059/**`, `tests/enterprise/HFS-E-0059/**`
  - `deliverable`: public export and private package source/symbol/path/spec/secret/key/customer-data/license leak scanners
  - `acceptance`: negative fixtures detect every forbidden cross-boundary artifact while preserving the public phase contract and sanitized benchmark evidence
  - `registers_profiles`: `["enterprise-leak-scan"]`
  - `validation`: `["item-loc-budget","enterprise-boundary","enterprise-package","enterprise-provenance"]`
  - `evidence`: pending

- [ ] `HFS-E-0060` Prove clean public reconstruction and private release isolation.
  - `kind`: validation
  - `execution_mode`: worker
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"Independent Rust build/validation tool and fixtures; never a shipped product process","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4300,"max_exclusive":5000}`
  - `depends_on`: `[HFS-E-0014, HFS-E-0017, HFS-E-0018, HFS-E-0057, HFS-E-0058, HFS-E-0059]`
  - `owned_paths`: `enterprise/tools/release_isolation/HFS-E-0060/**`, `tests/enterprise/HFS-E-0060/**`, `Docs/private/enterprise/HFS-E-0060/**`
  - `deliverable`: clean public Community rebuild, private package/retrieval verification, continuity, artifact-shape, and isolation matrix
  - `acceptance`: Community rebuilds without private dependencies; every public evidence digest recomputes; private install preserves Community semantics, contains no forbidden material, and adds no product process
  - `registers_profiles`: `["enterprise-release-isolation"]`
  - `validation`: `["item-loc-budget","@community-final-registry","enterprise-package","enterprise-provenance","enterprise-leak-scan","enterprise-operations","@enterprise-option-followups"]`
  - `evidence`: pending

## 9. Completion and Cleanup

Cleanup is authorized only after `HFS-E-0021` is `[x]`, the canonical recount
proves zero `[ ]`, zero `[_]`, and every current static and dynamically admitted
item `[x]`, both optional selectors are resolved, and no pending handoff,
integration, repair, validator, or inactive-candidate claim exists. The
independent `Artifacts/enterprise/evidence/HFS-E-0021/post_state_commit.yaml`
must also be durable and must recompute to the same release-manifest content
digest, structural digest, and canonical accepted checklist-state digest before
cleanup starts. Exact
`Artifacts/enterprise/execution/final_loc_reconciliation.yaml` must contain
executor/independent-auditor LOC-report pairs appropriate to each item's
execution mode whose exact ID set equals the final static-plus-dynamic checklist and whose
lineage totals all satisfy their planned maximum and strict 5000-line ceiling.

For `community_then_enterprise`, this is the only global cleanup point. The
identity-scoped global-cleanup principal removes its exact shared cron marker,
stops the shared scheduler and every remaining task-local tmux server from
either phase, terminates only recorded task-descended processes, and removes
shared and private runtime roots only after all references are durable. It runs
the frozen identity-scoped post-cleanup check immediately and again after one
scheduler interval, then writes a checksummed report under
`Artifacts/evidence/completion_cleanup/**`.

Completion requires that report to reconcile the final blueprint/capsule
index digests, release-manifest and checklist-state digests, selector epochs,
both phase ledgers, LOC-report ID set and digests, counts, optional decisions,
claims, handoffs, integrations, repairs, validators, processes, sockets, locks,
the shared cron marker, and all frozen runtime roots. Cleanup is idempotent and
never deletes Community or Enterprise canonical source, packages, accepted
tests, specifications, or durable evidence, and never touches unrelated host
processes.
