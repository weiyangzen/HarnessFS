# HarnessFS Community Blueprint

Phase: 1 — open-source Community release for validated two-to-four-node clusters.

The [design specification](HarnessFS_Design_Specification.md) defines product
behavior and release requirements. When Phase 1 is active, this file alone owns
Community implementation order, checklist state, dependency closure, and
acceptance evidence. Milestone headings are presentation groups, not implicit
dependency barriers.

## 1. Authority and State Protocol

- Authoritative path: `Docs/HarnessFS_Community_Blueprint.md`.
- `Artifacts/execution/blueprint_state.yaml` is the single atomic phase
  selector. It contains exactly one `active_phase`, `authoritative_path`,
  `authority_epoch`, `blueprint_generation`, and `blueprint_digest`; it is a
  selector and digest fence, never a second checklist or requirement source.
- `blueprint_digest` is the canonical structural digest of authority text,
  item IDs and fields, dependencies, ownership, deliverables, acceptance
  oracles, and validation declarations. It deliberately excludes mutable
  checkbox marks, evidence references, and derived counts/status. Ordinary
  `[ ] -> [_] -> [x]` state transactions therefore do not advance the
  generation or structural digest; graph or contract mutations do. After the
  final gate closes, a canonical checklist-state digest covers the structural
  digest plus sorted `(item_id, final mark, evidence artifact content digest)`
  tuples. It excludes Markdown formatting, derived surfaces, and the external
  post-state commit record that stores that digest, avoiding self-reference.
  For `HFS-C-0060`, the evidence artifact is its release manifest. The external
  Community post-state capsule index is fixed at
  `Artifacts/evidence/HFS-C-0060/post_state_commit.yaml`.
  Its non-self-referential generated LOC reconciliation is fixed separately at
  `Artifacts/execution/final_loc/community.yaml`.
- A standalone Community run freezes `active_phase: community` and
  `authoritative_path: Docs/HarnessFS_Community_Blueprint.md`. No other
  blueprint may be parsed, claimed, counted, or mutated during that run.
- Treat the selector as the complete five-tuple `(active_phase,
  authoritative_path, authority_epoch, blueprint_generation,
  blueprint_digest)`. In a two-phase run, the expected tuple is the accepted
  Community tuple and the replacement is the already sealed Enterprise tuple;
  all five expected and all five new values are pinned in the signed transition
  card. Partial-field updates, wildcard expectations, and an unsealed successor
  fail closed.
- The Enterprise blueprint is a sealed successor until `HFS-C-0060` is
  Master-accepted. Promotion order is fixed: durably write and verify the
  external Community post-state capsule index; enter admission drain; prove zero
  Community starting/live/running lanes and zero pending Community
  claim/handoff/integration/repair/validator; stop and verify absence of every
  Community task-local process, tmux socket, lock, and task root; write the
  durable Community phase-absence report plus retained-shared inventory at
  `Artifacts/evidence/community_phase_handoff/absence_report.yaml`; then
  perform exactly one five-tuple compare-and-swap and durably commit its result
  at `Artifacts/evidence/community_phase_handoff/promotion_cas_result.yaml`.
  Only after both the CAS and that exact result commit succeed may the
  Enterprise import/root node become eligible. Old-epoch claims and late
  handoffs are quarantined and cannot cross the phase boundary.
- Crash-injection validation at every transition write proves the selector is
  always exactly the old or new complete tuple, never `none`, mixed, or `both`;
  no Enterprise claim exists before the committed switch and result record,
  and no Community checklist, ordinary evidence, claim, handoff, product path,
  or status mutation is accepted after it. The sole post-switch write exception
  is the exact signed promotion result above, classified as shared transition
  metadata rather than Community item evidence.
- The execution specification freezes `run_mode` as either `community_only` or
  `community_then_enterprise` before the first claim. Community-only completion
  performs the terminal cleanup in Section 9; a two-phase run performs a
  phase-drain and promotion, and defers shared-controller cleanup to the
  Enterprise terminal gate.
- Item IDs match `HFS-C-[0-9]{4}`. An ID is never renamed, renumbered, or reused;
  moving an item between milestones does not change its ID. Every ID in the
  initial graph or ever committed as `admitted` remains a real checklist node
  in every later generation; it may not be deleted, tombstoned out of the DAG,
  or replaced by a new identity. A split preserves the original node and its
  accumulated lineage and creates new nodes only for still-unattributed future
  work; no changed line or evidence may be transferred to reset a budget.
- An item header is parsed only when it matches
  `^- \[( |_|x)\] \`(HFS-C-[0-9]{4})\``. Duplicate IDs, unsupported marks,
  missing dependencies, and dependency cycles are hard failures.
- `[ ]` means unimplemented, unverified, or returned for repair.
- `[_]` means a checksum-valid, self-tested worker handoff exists and canonical
  Master acceptance is still pending.
- `[x]` means the canonical Master integrated the result, ran the declared
  acceptance gates, reconciled the evidence reference, and accepted it.
- Workers never edit this file. The controller may write `[_]` only after it
  has durably harvested a valid handoff; only the canonical Master writes
  `[x]` or returns an item to `[ ]`.
- Both `[ ]` and `[_]` are unfinished. A dependency is closed only at `[x]`.
- `depends_on` is the complete dependency set. Document order and milestone
  order must not create synthetic edges.
- `kind` values `milestone gate`, `release gate`, `final Master gate`, and
  `measured decision` imply `execution_mode: master_only`; the scheduler may
  prepare their evidence but must never issue them as ordinary worker claims.
- The exact `kind: validation` maps to `execution_mode: validation_only`; every
  other non-Master kind maps to `execution_mode: worker`. The parser writes the
  derived mode into each immutable claim/acceptance card, so no scheduler may
  reinterpret it from presentation order or free-form intent.
- Allowed execution modes are `worker`, `validation_only`, and `master_only`.
  Claim/acceptance records bind the mode, actor role, immutable issuer identity,
  and repository lease; only the controller may reserve worker/validation
  claims and only the configured canonical Master identity may issue an
  acceptance card or write `[x]`.
- The five milestone-gate nodes are real failure-contract layers: later
  distributed or performance work relies on the accepted behavior of the
  preceding laboratory. No other dependency may be inferred from a heading.
- `owned_paths` are repository-relative path patterns, never descriptive
  labels. Before a claim is launched, its immutable claim card must narrow
  them to non-overlapping exact writable paths; unresolved ownership fails
  closed.
- `owned_paths` governs product/task payload only. A separate actor-scoped
  control-plane allowlist is fixed for every item: the controller may atomically
  update only its claim/index/status records under `Artifacts/execution/**`,
  harvest its immutable handoff under `Artifacts/handoffs/<item-id>/**`, and
  write `[_]` plus derived counts/status; the canonical Master acceptance card
  may write `Artifacts/evidence/<item-id>/**`, that item's header/evidence field
  and derived counts/status in this blueprint, except that its grant for
  `HFS-C-0060` explicitly excludes
  `Artifacts/evidence/HFS-C-0060/post_state_commit.yaml`. Control-plane permission never
  authorizes product files, worker access, or another item's records.
- The identity-scoped profile-registry commit principal is the sole ordinary
  acceptance actor allowed to update exact
  `Artifacts/execution/validation_registry.yaml` and the one exact generated
  result record
  `Artifacts/execution/profile_registry_commits/<item-id>.yaml`. It activates
  only under a checksum-valid canonical Master acceptance card for one item
  whose `registers_profiles` is nonempty. That card pins the exact old registry
  digest, candidate-new registry bytes/digest, accepted producer-evidence
  digest, profile names and complete entries, repository lease, current
  authority tuple, prepared audited `[x]` patch digest, and result schema.
  Commit is an old-digest compare-and-swap followed by file and parent-directory
  fsync, reread, and a durable checksummed result record. Recovery is
  deterministic: `current == old` retries the same CAS; `current ==
  candidate-new` plus an exact card/bytes/digest match idempotently completes
  the result record and then commits only the already audited `[x]` patch;
  every other current/staged/card combination fails closed. A stale expected-old
  digest leaves old authoritative only when the current digest still equals
  old; a durable candidate-new registry is never rolled back or stranded before
  producer acceptance. It cannot change the blueprint except through that exact
  prepared `[x]` patch, product, claim, selector, graph, another producer's
  entry, or any evidence. The prepared registry delta is an executor addendum
  attributed to that producer's LOC lineage and is independently replayed
  before commit. On success, every still-live claim pinned to the old registry
  digest is either explicitly valid under the versioned append-only
  compatibility rule or retired and reissued; any mismatch blocks `[x]`.
- The identity-scoped structural-mutation principal is the sole actor permitted
  to change the Community graph contract. Its immutable signed card narrows one
  repository-lease transaction to this blueprint, exact
  `Artifacts/execution/id_reservations.yaml`, the generation/digest fields in
  exact `Artifacts/execution/blueprint_state.yaml`, exact
  `Artifacts/execution/validation_registry.yaml`, exact
  `Artifacts/execution/status.yaml`, exact `Artifacts/execution/spec.yaml`, exact
  `Artifacts/execution/bootstrap/source_snapshot.json`, exact
  `Artifacts/execution/community_controller_state.json`, and—only when a
  graph generation requires an enforceable parser/materializer migration—exact
  `tools/harnessfs_execution_authority.py`, exact
  `tools/harnessfs_execution_controller.py`, exact
  `tools/harnessfs_execution_tick.sh`, exact
  `tools/harnessfs_task_finalize.py`, and exact
  `tools/harnessfs_loc_auditor.py`, and exact
  `tests/test_harnessfs_execution_controller.py`. It also reseals exact
  `Artifacts/enterprise/execution/sealed_successor.yaml` in
  `community_then_enterprise` mode, exact
  one exact generation-scoped reservation transaction and its exact staged
  ledger sibling under `Artifacts/execution/`, exact
  `Artifacts/execution/graph_mutations/commit_pointer.yaml`, and one exact WAL under
  `Artifacts/execution/graph_mutations/<old-generation>-<new-generation>.wal`.
  It has no product, ordinary-evidence, claim, handoff, arbitrary selector-field,
  path, or authority-triplet permission beyond the exact generation/digest grant
  above.
  Except for the preliminary crash-safe reservation or abort ledger transition
  defined below, before any graph-bundle authoritative write it enters admission
  drain, resolves or retires every old-generation claim and provisional handoff,
  writes and fsyncs a prepare record containing the complete expected-old and
  candidate-new bundle digests, stages and fsyncs every member, and durably
  advances one commit pointer. Crash recovery exposes exactly the complete old
  bundle or complete new bundle: an uncommitted WAL restores old, and a committed
  WAL completes new idempotently. A Community structural change atomically
  invalidates and reseals that exact successor record in the same bundle; the
  active selector preserves `active_phase=community`, the authoritative path,
  and `authority_epoch` while atomically advancing its Community generation and
  structural digest to the committed candidate. No claim is eligible during
  prepare, staging, commit, or recovery.
- Only after checklist closure and authorization by the frozen run mode's
  terminal cleanup gate may the terminal-drained cleanup principal write
  `Artifacts/evidence/completion_cleanup/**` and remove exact controller-owned
  cron/runtime surfaces enumerated in the execution specification. In this
  phase that grant exists only for `community_only`; a two-phase run defers it
  to the Enterprise terminal gate. Its signed card pins those paths and
  identities and grants no canonical product write permission.
- In `community_then_enterprise` mode, the phase-transition principal may write
  only exact `Artifacts/evidence/community_phase_handoff/absence_report.yaml`,
  exact `Artifacts/evidence/community_phase_handoff/promotion_cas_result.yaml`,
  and the atomic selector five-tuple. Its signed card pins both complete tuples,
  the Community absence surfaces, retained shared controller/cron/scheduler/
  runtime inventory, repository lease, and result schema. After the CAS it may
  only finish or recover the idempotent signed result record; it cannot delete
  shared surfaces or write product, checklist, ordinary evidence, claim, or
  handoff paths.
- After `HFS-C-0060` alone reaches `[x]`, the identity-scoped post-state
  principal may write only
  `Artifacts/evidence/HFS-C-0060/post_state_commit.yaml`. Its signed card pins
  the complete expected Community selector five-tuple, structural digest,
  every final item tuple, the release-manifest content digest, and exact
  `Artifacts/execution/final_loc/community.yaml` content digest. Create,
  retry, and fsync require exact equality with the current selector; promotion
  fences every later replay. It may not change this blueprint, the selector,
  product paths, another evidence artifact, or any runtime ledger. Its record
  also binds the already durable final-LOC-reconciliation digest.
- Master-only nodes use an immutable acceptance card with the same exact
  writable/read-only path, baseline, dependency-digest, and conflict rules;
  they never receive an ordinary worker claim or an unrestricted canonical
  write grant.
- Exact paths must remain below the repository root after no-follow
  normalization. Absolute paths, `..`, symlink/hardlink aliases, undeclared
  rename/delete targets, and whole-repository read sets are rejected. Worker
  and Master result schemas prove `changed_paths ⊆ writable_paths`; every
  materialized file has an independent inode.
- Each task root resolves beneath the exact runtime root frozen in the
  execution specification and is disjoint from the canonical checkout and all
  other task roots. Controller metadata is revalidated by inode/digest at
  materialization, launch, and harvest; path swaps or unexpected link counts
  retire the claim rather than widening access.
- Every item has one field per bullet. Every accepted item must replace
  `evidence: pending`. A `[_]` item names exactly one `self_tested` handoff
  reference with patch, baseline, result, command, outcome, and artifact
  digests. An `[x]` item names a distinct Master acceptance reference with the
  integrated canonical baseline, dependency-acceptance digests, and fresh
  Master rerun outcomes. That reference is the immutable pre-audit manifest
  candidate, not the later generated acceptance envelope. The blueprint
  evidence reference always points to the
  immutable, pre-audit manifest candidate whose content digest is known before
  the prepared state patch is frozen; that candidate declares fixed report and
  comparison paths/schemas without their resulting digests. After audit, a
  separate generated acceptance-envelope record binds the candidate digest,
  executor aggregate/addenda, auditor report, comparison, and prepared-state-
  patch digest. It is not the reference named by `[x]`, never becomes the
  blueprint evidence artifact, never feeds
  checklist-state hashing, and never enters that item's LOC input; it is a
  reproducible verification record derived from already counted immutable
  inputs. Worker evidence alone can never satisfy `[x]`.
- Reopening an accepted dependency invalidates every transitively dependent
  item whose acceptance manifest pins its old digest. Those descendants return
  to `[ ]` (or `[_]` only after a new valid handoff); re-accepting the upstream
  item does not revive stale descendant evidence.
- Every claim and acceptance card pins `authority_epoch`, `active_phase`,
  `authoritative_path`, `blueprint_generation`, and the structural
  `blueprint_digest`. `Artifacts/execution/blueprint_state.yaml` is the sole
  controller-owned selector/generation/digest record. Graph mutation is allowed
  only through the structural-mutation principal's protocol above. Under its
  admission drain and repository lease, exact
  `Artifacts/execution/id_reservations.yaml` is a checksum-chained append-only
  sequence of `(sequence, prior_digest, item_id, state, record_checksum)`
  transition records. Before candidate validation, a separate crash-safe ledger
  transaction writes exact `Artifacts/execution/id_reservations.next.yaml`
  containing the complete verified prior ledger plus exactly one appended
  `reserved` record; it then fsyncs that temporary sibling, writes and fsyncs
  the expected-old/candidate-new ledger digests and state to exact
  `Artifacts/execution/id_reservations.txn.yaml`, atomically replaces the
  ledger, fsyncs its parent directory, marks the transaction committed, and
  rereads the complete chain before publishing `reserved`. The prepared
  transaction retains the complete expected-old and candidate-new bytes and
  digests until commit is durable. Recovery uses a digest state matrix: when
  the current ledger equals candidate-new and the prepared transaction is
  valid, it completes and marks commit even if the crash preceded that mark;
  when the ledger equals expected-old, it either completes candidate-new from
  retained staged bytes or preserves expected-old and records the reservation
  aborted; every other combination fails closed under admission drain. Thus a
  rename-plus-directory-fsync can never be mistaken for rollback, and no
  unverified or torn state is a reusable allocation. The
  graph WAL's expected-old
  bundle must therefore already contain that durable reservation. A valid
  candidate commits an `admitted` transition in its candidate-new bundle, so WAL
  rollback restores the still-burned `reserved` state rather than a reusable ID.
  Rejection or abandonment uses the same fixed temp/transaction paths and
  independent atomic replace/fsync/reread protocol from `reserved` to `aborted`;
  recovery must resume or abort a surviving reservation, never erase or
  reallocate it. Reservation precedes graph-WAL preparation; `admitted` remains
  the sole ledger transition inside the graph bundle. Every state burns the ID
  permanently. The next
  possible Community allocation after the admitted generation-3 repair node is
  `HFS-C-0099` and
  advances monotonically above the highest ID ever recorded in exact
  `Artifacts/execution/id_reservations.yaml`. The transaction builds the
  candidate document and reruns the full parser/DAG/profile/path/final-closure
  validation. The candidate node-ID set must be a monotonic superset of the
  current node set and every ledger ID ever marked `admitted`; no accepted,
  unresolved, split-origin, or historical admitted node may disappear. If any
  existing node's structural field, dependency, ownership, deliverable,
  acceptance oracle, validation declaration, profile production, technology,
  or LOC contract changes, the same graph transaction clears its old evidence,
  returns it to `[ ]`, and recursively invalidates every accepted descendant
  whose pinned dependency or structural digest is stale. A new generation never
  preserves `[x]` for a changed node or revives a descendant's old evidence.
  The graph WAL carries a checksum-bound per-line structural-diff attribution
  manifest. Every handwritten addition and deletion in this blueprint,
  registry, status, or migration metadata belongs exactly once to an item
  lineage: an existing-node field edit belongs to that node; a new node's
  definition and pre-origin setup belongs to the triggering split/decision node
  or its own explicitly recorded pre-origin lineage before its baseline is
  frozen. Unattributed, duplicate-attributed, or post-baseline-hidden structural
  work blocks commit, and executor/auditor terminal replay includes this
  manifest.
  Splitting or replacing a profile producer also records the old
  producer as superseded, transfers the profile to exactly one new producer,
  reconnects every consumer dependency, advances the registry digest, and
  retires or reissues every affected claim. Only a valid candidate may commit
  the blueprint, generation record, structural digest, ID ledger, affected
  dependencies, versioned profile registry, derived counts, and status surface
  while preserving `active_phase=community`, the authoritative path, and
  `authority_epoch`; only the phase-transition principal may replace those
  authority fields. Accepted
  evidence for unchanged nodes remains pinned to its dependency digests; no
  old-generation live/provisional record may resume without a new signed card.
- Before the first Community claim, setup must either initialize this exact
  94-item graph or migrate an older entirely unclaimed scaffold through that
  same WAL protocol. Any legacy claim, handoff, acceptance evidence, or checkbox
  transition makes bootstrap migration fail closed. The current Community bundle
  and the exact 67-node sealed Enterprise-successor bundle must both be durable
  before the shared execution specification, first claim card, or promotion card
  is frozen; later Community graph changes invalidate and require resealing the
  successor tuple before admission resumes.
- Required item fields are `kind`, `change_class`, `technology`, `loc_budget`,
  `depends_on`, `owned_paths`, `deliverable`, `acceptance`, `validation`, and
  `evidence`; `design_ref` and
  `registers_profiles` are optional independent fields. `validation` is a JSON
  array of already registered profile names or the reserved final selectors.
  A producer instead declares `registers_profiles`; its immutable claim card
  supplies exact bootstrap commands, Master runs them during acceptance, and
  only then authorizes the profile-registry commit principal above to append
  those profiles to the versioned registry before the audited `[x]` patch may
  commit.
- Reserved selectors are deterministic: `@final-registry` expands to every
  profile in the locked Community registry, including the open-source release
  and independent benchmark-audit profiles; and
  `@cleanup-post-check` invokes the exact identity-scoped absence check frozen
  in `Artifacts/execution/spec.yaml`. Every unresolved expansion fails, as does
  any other empty expansion.

### 1.1 Technology and Handwritten-LOC Contract

- `change_class` is exactly `code-bearing` or `non-code`. A `non-code` item may
  add tests, manifests, configuration, scripts, or documentation only when none
  is compiled, interpreted, executed, imported, sourced, or used as a code
  generator; otherwise it is `code-bearing`.
- `technology` is a single-line JSON object with exact keys `primary`,
  `allowed`, `artifact_role`, and `ffi`. `primary` is one of `c11`, `cpp20`,
  `rust`, `mixed`, or `not_applicable`; `allowed` is a duplicate-free JSON array
  containing only `c11`, `cpp20`, and `rust`. A `non-code` item must use
  `{"primary":"not_applicable","allowed":[],...}`. Product code is C++20;
  C11 is limited to thin ISA-L, liburing, libfuse, syscall, or other reviewed C
  ABI shims, and Rust is limited to independent models, validators, auditors,
  and execution tools. Neither C11 nor Rust may create another shipped daemon,
  sidecar, mount, supervisor, or web product process. Existing Python planner
  code is a frozen reference input; no new Python execution module is authorized.
- `loc_budget` is a single-line JSON object with exact keys `metric`,
  `planned_max`, and `max_exclusive`. Its metric is always
  `canonical_handwritten_delta_ploc_v1`, `planned_max` is an integer no greater
  than `4800`, and `max_exclusive` is exactly `5000`. No waiver, generated-code
  substitution, retry, rebase, split commit, or reopened claim can raise or
  reset the limit.
- The metric follows the item's immutable first origin through its complete
  patch, retry, repair, rebase, worker replacement or retirement, discarded
  result, integration amendment, reopen, and acceptance-fix lineage. A
  checksum-chained append-only event manifest records every transition and
  patch digest in order; changing workers, retiring or replacing a result, or
  reopening an item never deletes or resets earlier attributed work. It counts
  every event's physical text-line additions and deletions, including blank
  lines, in first-party handwritten
  product source, tests, fault tools, benchmark harnesses/adapters/analysis,
  build and packaging logic, generators, schemas, configuration, templates,
  and documentation. Replacing a line counts its deletion plus its addition; a
  rename or move counts every removed line plus every added line. Formatting
  first, whitespace-only changes, and dividing work across commits do not change
  the result. An origin-to-final net diff cannot replace event-ledger replay or
  cancel intermediate work. Unknown file classes and hidden executable content
  fail closed.
- Generated output is excluded only when a pinned first-party generator,
  template/input set, argv, toolchain, and digest reproduce it byte-for-byte;
  the generator, templates, inputs, and tests remain counted. Third-party code
  is excluded only when unmodified, pinned by upstream digest, identified in the
  accepted SBOM, and accompanied by provenance; a local patch makes the touched
  content first-party and counted. Raw benchmark samples are excluded, while
  every producer, adapter, scheduler, parser, statistic, fixture generator, and
  report template is counted.
- The execution specification freezes the baseline `item-loc-budget` profile
  before the first claim. Every item consumes it. For `worker` or
  `validation_only` mode, a `[_]` handoff contains a checksum-bound executor
  `loc_report` with origin, ordered event/patch digests, classified paths,
  per-event and per-file additions and deletions, exclusions/provenance,
  per-class counts, and cumulative total. A `master_only`
  node receives no worker claim;
  its scoped Master executor records the corresponding first report directly.
  Every later handwritten Master conflict resolution, integration amendment,
  acceptance fix, and executable registry payload appends a signed executor
  addendum; the final executor aggregate sums the first report and every counted
  addendum instead of replacing the worker total. Prospective controller-rendered
  acceptance manifests and authoritative checkbox, evidence, count, status, and
  ordering patches are generated metadata only when the pinned controller,
  canonical inputs, template, argv, and digest reproduce them byte-for-byte.
  Their additions and deletions remain in a checksum-bound physical-delta audit
  but consume zero product PLOC; the generator, inputs, templates, executable
  registry payloads, and tests remain counted. Historical events stay counted
  exactly as recorded and no earlier lineage total may change. Only the audited
  identical generated bytes may commit. The manifest candidate declares fixed LOC-report
  and comparison paths/schemas but never contains its own resulting report or
  comparison digest. Before acceptance, the canonical Master freezes the exact
  normalized state-patch bytes and digest without committing them. In every
  mode, a distinct identity-scoped LOC auditor independently checks out the
  immutable origin, replays the complete claim/retry/repair/rebase/worker-
  replacement/retirement/reopen and integration manifests including the
  manifest candidate and prepared state patch, compares the replayed candidate
  with the integrated canonical tree so an unlogged change cannot disappear,
  reruns the profile without write permission, and records a second report plus
  a generated comparison record.
  Only if the final executor aggregate and auditor report match may the
  canonical Master atomically commit those exact digest-bound state-patch bytes;
  regeneration, amendment, or substitution after audit invalidates acceptance.
  The post-audit generated acceptance envelope records both mode-aware reports,
  their comparison, the manifest-candidate digest, and the prepared-state-patch
  digest without becoming the blueprint evidence artifact or a checklist-state
  or LOC input, so the counted manifest remains non-self-referential. The
  auditor may write only the exact generated report path frozen per item and,
  for the terminal gate, exact `Artifacts/execution/final_loc/community.yaml`;
  it has no source, blueprint, evidence-manifest, or checklist permission. Either
  total exceeding `planned_max`, disagreeing, or containing an unresolved
  classification prevents `[_]`/`[x]`. Before a lineage exceeds its immutable
  `planned_max` or approaches `5000`, the controller must stop assigning new
  work and may use the structural protocol to split only still-unattributed
  future work into a new never-used ID; the original node and every line already
  attributed to it remain unchanged. Once either independently reconstructed
  total reaches `5000`, that release/run lineage is terminally failed: no split,
  retry, reopen, reassignment, waiver, or new ID can repair it, and work may
  continue only in a new release/run with the failed lineage retained as
  evidence.
- `HFS-C-0060` additionally proves the accepted LOC-report ID set equals the
  current checklist ID set exactly, every report pins the current structural
  digest and accepted evidence lineage, and no item is missing, duplicated, or
  above its budget. Graph mutation and allocation are forbidden after this
  terminal LOC reconciliation and final acceptance.
- That terminal reconciliation plus `HFS-C-0060 [x]` is an irreversible seal.
  It permanently revokes every ordinary controller/Master checklist, evidence,
  acceptance, reopen/repair, graph, registry, and ledger mutation authority; the
  general permission to return `[x]` to `[ ]` no longer applies. Only idempotent
  verification/completion of the exact sealed generation, the scoped post-state
  commit, Community-to-Enterprise promotion in two-phase mode, and the selected
  identity-scoped cleanup remain authorized. Any later counted-content or state
  mutation fails closed and requires a new release lineage outside this run.

## 2. Repository Execution Specification

Current baseline (discovery snapshot, not a worker baseline):

- The repository contains the Python capacity planner and its unit tests, but
  no C++ build manifest, daemon, client, packaging, benchmark, or fault-test
  harness. Existing planner code is evidence for one bounded item only.
- Discovery was performed on branch `main`, upstream `origin/main`, at commit
  `cf74c55`. The documentation reorganization itself makes the canonical
  checkout dirty; a controller must record the full HEAD plus canonical diff
  digest in every immutable claim card and preserve unrelated user changes.
- The canonical repository root is the directory containing `.git`; all paths
  in this blueprint are resolved relative to that root.
- Full-repository worker copies and writes to the canonical checkout are
  forbidden. A claim receives only its declared writable paths and justified
  read-only bootstrap files.
- `read_only_paths` is a finite, individually justified set derived only from
  accepted dependency manifests, the locked build/validation registry, and
  item-specific fixtures. The controller rejects complete-tree enumeration,
  unaccepted sibling implementation paths, secrets, runtime state, links, and
  full-checkout sentinel combinations.

Validation profile registry base:

| Profile | Exact argv | Environment | Fixtures | Acceptance oracle | Artifact policy | Owner |
|---|---|---|---|---|---|---|
| `item-loc-budget` | frozen by `Artifacts/execution/spec.yaml` as a repository-local argv array before the first claim | locale/timezone and formatter/tool versions pinned by the execution specification | immutable item origin, complete patch lineage, path-classification/provenance rules, current structural digest | exit `0`; exact item ID/technology/change-class/budget match, `planned_max <= 4800`, independently counted total is `< 5000` and `<= planned_max`, all exclusions prove provenance | checksum-bound JSON report only; no source mutation | repository execution baseline |
| `planner-unit` | `["python3", "-m", "unittest", "-v", "tests.test_hfs_plan"]` | `{"PYTHONDONTWRITEBYTECODE":"1"}` | `tools/hfs_plan.py`, `tests/test_hfs_plan.py` | exit `0`; all discovered planner cases pass | no generated artifacts | repository baseline |
| `planner-smoke` | `["python3", "tools/hfs_plan.py", "--nodes", "6", "--raw-tb", "18", "--policy", "raid6"]` | `{"PYTHONDONTWRITEBYTECODE":"1"}` | `tools/hfs_plan.py` | exit `0`; reports Enterprise, raid6, COLD `4+2`, six nodes, and `18.00 TB` raw; certification remains the responsibility of `HFS-C-0006`/`HFS-C-0007` | stdout evidence only | repository baseline |
| `planner-clean` | `["find", "tools", "tests", "(", "-type", "d", "-name", "__pycache__", "-o", "-type", "f", "-name", "*.pyc", ")", "-print", "-quit"]` | `{}` | `tools/**`, `tests/**` | exit `0` and empty stdout | no generated artifacts | repository baseline |

- Every validation token must appear in a repository-local registry with its
  exact argv, environment, required fixtures, artifact policy, and owning item
  before an item that consumes it may be claimed. `HFS-C-0001` registers
  `cpp-build`, `cpp-unit`, `rust-build`, and `rust-unit`. Later producer items register
  their own new profiles as part of their deliverable and validate the runner
  with bootstrap commands that do not consume the profile being registered.
- `posix`, `fault`, `linearizability`, `benchmark`, `package`,
  `edition-membership`, `community-production`, `open-source-release`, and
  `benchmark-audit` are initially unresolved because the repository does not
  yet provide their entry points.
- Before the first claim, the execution specification freezes the registry
  schema and base-entry digest. Producer items may append a versioned entry
  only through Master acceptance; each claim pins the registry digest it uses,
  and `HFS-C-0060` locks the final registry before the release rerun.
- Validation must be item-relevant. An inapplicable profile is omitted rather
  than recorded as a pass.

Profile ownership (a profile becomes consumable only after its producer is
Master-accepted):

| Profiles | Producer |
|---|---|
| `item-loc-budget`, `planner-unit`, `planner-smoke`, `planner-clean` | repository baseline |
| `cpp-build`, `cpp-unit`, `rust-build`, `rust-unit` | `HFS-C-0001` |
| `codec-property` | `HFS-C-0004` |
| `placement-property` | `HFS-C-0006` |
| `repair-flow-property` | `HFS-C-0007` |
| `model-replay` | `HFS-C-0065` |
| `storage-restart` | `HFS-C-0068` |
| `mount-smoke` | `HFS-C-0071` |
| `publication-model` | `HFS-C-0073` |
| `manifest-fault`, `locator-replay`, `cleaner-fault`, `CLI-integration` | `HFS-C-0014`, `HFS-C-0015`, `HFS-C-0017`, `HFS-C-0018` |
| `posix`, `fault` | `HFS-C-0019`, `HFS-C-0020` |
| `Raft-fault` | `HFS-C-0077` |
| `session-model` | `HFS-C-0023` |
| `fencing-fault` | `HFS-C-0079` |
| `distributed-layout` | `HFS-C-0080` |
| `linearizability` | `HFS-C-0026` |
| `distributed-repair` | `HFS-C-0082` |
| `coldifier-fault`, `snapshot-fault` | `HFS-C-0030`, `HFS-C-0033` |
| `rebalance-GC-fault` | `HFS-C-0085` |
| `disaster-recovery` | `HFS-C-0087` |
| `upgrade`, `metrics-integration` | `HFS-C-0037`, `HFS-C-0038` |
| `edition-membership` | `HFS-C-0036` |
| `package` | `HFS-C-0039` |
| `community-production` | `HFS-C-0040` |
| `benchmark` | `HFS-C-0090` |
| `open-source-release` | `HFS-C-0093` |
| `benchmark-audit` | `HFS-C-0062` |
| `extension-control-spi`, `extension-io-spi`, `extension-repair-spi` | `HFS-C-0094`, `HFS-C-0095`, `HFS-C-0096` |

Artifact and route policy:

- As a conservative, repository-local default, source, tests, small
  deterministic fixtures, and reviewed specifications may be committed. Large
  traces, disk images, benchmark payloads, credentials,
  and generated build trees must remain outside Git; accepted evidence stores
  only checksums and durable references unless repository policy later says
  otherwise.
- The Community public surface includes `include/**`, `src/**`, `schemas/**`,
  `model/**`, `tools/**`, `tests/**`, `benchmarks/**`, `packaging/**`, and
  `Docs/**`, plus build manifests, license/notice/security/contribution files,
  public extension interfaces, release SBOM, and provenance. A large public
  artifact may live in content-addressed storage only when its immutable digest,
  retrieval instructions, and independent verifier are committed.
- Community build, test, package, and all two-to-four-storage-node operation
  must not link, download, load, or call any closed-source component. Private
  Enterprise source, entitlement verification, credentials, and CI state must
  be absent from public Git history, not merely ignored. The clean-public-clone
  validation fails on a proprietary dependency, secret, unlicensed first-party
  file, missing source for a shipped Community binary, or unreproducible
  package.
- This blueprint selects no worker platform, model, service tier, concurrency,
  runtime root, or scheduler cadence. Before the first claim, a controller must
  write the one repository-local execution specification at
  `Artifacts/execution/spec.yaml`. It freezes these values, the validation
  registry, claim/result/Master-acceptance schemas, evidence and immutable
  handoff roots, completion ledgers, exact cron marker, capacity limits, lease
  policy, and cleanup surfaces. The blueprint alone authorizes no worker
  process.
- If that specification selects Codex, it must freeze task-local
  `tmux_codex_tui`, `/goal`, one interactive process tree, one private writable
  `CODEX_HOME`, and one authenticated active goal per claim. App-server,
  `codex exec`, shared daemons/tmux/state, and no-tmux workers are forbidden
  without fallback. Route, cwd, PID/start time, thread, and goal identity must
  all authenticate before a lane counts as live.
- Atomic claim records live under `Artifacts/execution/claims/**`. Required
  fields are `claim_id`, `run_id`, `item_id`, `execution_mode`, `active_phase`,
  `authoritative_path`, `authority_epoch`, `baseline`, `spec_digest`,
  `blueprint_generation`, `blueprint_digest`,
  `dependency_acceptance_digests`, `task_root`, exact
  `writable_paths`, exact `read_only_paths`, `lease`, `retry_budget`, and
  `status`. Result and Master-acceptance records use distinct schemas and roots
  under `Artifacts/handoffs/**` and `Artifacts/evidence/**`.
- Under the repository scheduler lease, one atomic item index maps each
  `item_id` to at most one unfinished `claim_id`; reserve, release, retire, and
  repair transitions compare-and-swap both records together. A checklist `[ ]`
  may therefore have one reservation but never two concurrent claims.
- Every tick harvests a finished result and immutable patch before pruning
  stale liveness. Harvest accepts only the active claim identity with matching
  item, run, `active_phase`, `authoritative_path`, `authority_epoch`, baseline,
  specification and blueprint generation/digests, exact task root and result
  checksum, and requires all five selector fields to equal the current selector
  at harvest. After a phase CAS every old-Community result is late even if its
  remaining fields match; late or mismatched results are quarantined and can
  neither change a checkbox nor enter the integration queue.
  Ordinary repair reuses the same task root, thread, active goal, and claim
  identity with a follow-up turn unless Master explicitly retires that claim.
- Durable evidence references use `sha256:<digest>@<repository-relative-path>`;
  temporary task roots are invalid evidence locations. Claim, handoff,
  integration, repair, blocked, and acceptance records remain live until the
  final Master gate reconciles them.
- Broad patterns below are candidate creation scopes, not concurrent write
  grants. Before materialization, the claim planner enumerates exact existing
  and proposed new files under those prefixes; Master validates that finite
  list, then the controller computes conflicts. A prefix matching no current
  file is valid only with a nonempty approved creation list. Conflicting claims
  enter separate integration waves.
- Each claim card freezes finite applicability and coverage sets before worker
  launch: supported versions/topologies/operations, fault combinations,
  benchmark cases, seeds, iterations, schedules, and allowed omissions. Empty
  sets are invalid unless the owning item explicitly accepts a documented
  non-applicability decision. Master acceptance compares evidence against these
  frozen sets, never against a worker-selected subset.

Community product invariants:

- Official Community releases serve exactly two through four storage nodes.
  Two nodes use 2/2 CP metadata or an independent external witness; three and
  four nodes use three voters. A fifth net storage node and a role change that
  begins accepting shards fail before mutation with a stable plan-only
  `enterprise_required` result. Clients and metadata-only witnesses do not count.
- Community contains the complete correctness implementation for its supported
  topologies: POSIX namespace behavior, REP2/REP3 and applicable COLD layouts,
  mTLS 1.3, session deduplication, capability/epoch fencing, checksum and scrub,
  repair/replacement, O(1) snapshots, proof-gated GC, incremental backup,
  verified empty-cluster restore, upgrade/rollback, metrics, and every accepted
  fast path. No feature flag may weaken checksum verification, quorum fencing,
  plan-first mutation, or durable publication.
- Performance has no edition throttle. Every result used for release is
  generated by the public harness, and all raw data, configurations, exclusions,
  statistical code, and claims are public and independently recomputable.
- The V1 shipped operator executable inventory is exactly `hfsd` plus the
  `hfs` CLI. Server, mount, and optional mount-supervisor processes are modes
  of that same `hfsd` executable; `hfs.ko` is a future artifact, and no extra
  daemon, sidecar, web service, mount binary, or supervisor binary is shipped.
- `HFS-C-0060` emits the immutable Community contract manifest consumed by any
  successor edition: source/package/SBOM digests, supported feature and operation
  IDs, wire/on-disk schemas, security invariants, topology matrix, validation
  registry, benchmark cases, and accepted evidence digests.

Initial derived counts: `[ ] = 4`, `[_] = 1`, `[x] = 98`.
The actor authorized for a checklist transition atomically recounts them in the
same transaction. Item headers are state authority; count drift is a hard
validation failure.

Operational execution state is generated from this SSOT into `Artifacts/execution/status.yaml` and `Docs/HarnessFS_Community_Gantt.md`; this structural authority text deliberately does not duplicate mutable lanes, frontiers, or underfill reasons.

The checklist item slots are a dynamic BFS execution projection owned only by the canonical Master/controller. Every `[x]` item is layer 0; every unfinished item is `1 + max(direct dependency layer)`. Blueprint, Gantt, Master integration, and worker admission use the same `(layer, descending direct unlocks, descending descendant unlocks, stable item ID)` order. The controller first materializes the complete dependency-clear frontier and only then applies path-conflict and resource limits. Workers may consume this order but never reorder the SSOT. Item-block position is excluded from the structural digest; item identity, fields, dependencies, budgets, marks, evidence, and derived counts retain their existing authority rules. This paragraph enables the dynamic BFS execution projection.

## 3. M0 — Formats and Model

- [x] `HFS-C-0055` Publish the full performance and repair matrix.
  - `kind`: release gate
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"benchmark_validation","ffi":"file_evidence"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1950,"max_exclusive":5000}`
  - `design_ref`: §12.1 gate 11
  - `depends_on`: `[HFS-C-0038, HFS-C-0046, HFS-C-0090]`
  - `owned_paths`: `tests/release/HFS-C-0055/**`, `Artifacts/evidence/HFS-C-0055/**`
  - `deliverable`: public environment-qualified two-to-four-node performance, resource, and repair matrix
  - `acceptance`: for every preregistered healthy/repair and cold/warm Community cell, public evidence reports p50/p95/p99, throughput, CPU cycles/byte, memory, network bytes/logical byte, EC amplification, repair progress and rebuild time, foreground latency during repair, and exact readable/writable/self-healing state; all applicable Design §6 and Community benchmark-contract thresholds pass, and any missing cell, hidden failed run, or unmet threshold blocks `[x]`
  - `validation`: `["benchmark","item-loc-budget"]`
  - `evidence`: sha256:10c7b0736be1389eb419959a6731036d3519ed2651f6c0a48aa0a0fb15d37fe5@Artifacts/evidence/HFS-C-0055/acceptance.yaml

- [x] `HFS-C-0090` Implement benchmark statistics, evidence verification, and public reports.
  - `kind`: validation infrastructure
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"benchmark_tool","ffi":"file_evidence"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4500,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0041, HFS-C-0088, HFS-C-0089]`
  - `owned_paths`: `benchmarks/analysis/**`, `benchmarks/evidence/**`, `benchmarks/report/**`, `tests/benchmark/analysis/**`, `tests/benchmark/report/**`
  - `deliverable`: checksum-bound evidence schema, paired bootstrap statistics, threshold/composite oracle, completeness verifier, and reproducible public report renderer
  - `acceptance`: from immutable deterministic fixtures, independent reruns reproduce every sample, p50/p95/p99, throughput, resource metric, paired 95% interval, practical-equivalence label, composite and pass/fail decision exactly; missing/altered cells, post-result protocol changes, unsupported claims, hidden failures, or local-NVMe durability mislabeling are detected, and all raw outcomes remain visible
  - `registers_profiles`: `["benchmark"]`
  - `validation`: `["rust-build","rust-unit","item-loc-budget"]`
  - `evidence`: sha256:7e06d0e1d090cbedbb6393fb3801c1b74e4bda75874dd7062f905b3751bd1ede@Artifacts/evidence/HFS-C-0090/acceptance.yaml

- [x] `HFS-C-0058` Prove the official Community storage-node boundary.
  - `kind`: release gate
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"membership_validation","ffi":"process_argv"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":2500,"max_exclusive":5000}`
  - `design_ref`: §12.1 gate 13
  - `depends_on`: `[HFS-C-0036, HFS-C-0039, HFS-C-0040]`
  - `owned_paths`: `tests/release/HFS-C-0058/**`, `Artifacts/evidence/HFS-C-0058/**`
  - `deliverable`: official Community two-to-four-node admission and node-five rejection evidence matrix
  - `acceptance`: fresh, replacement, rejoin, storage-role-change, client, and metadata-only-witness cases prove that official Community packages admit storage nodes two through four, do not count clients or witnesses, preserve one-for-one identity-safe replacement without net expansion, and reject node five or any later net storage expansion through CLI and direct RPC with the same plan-only `enterprise_required` result before Raft membership, device formatting, shard placement, or other mutation; this is an official distribution boundary, not a claim that forks cannot change open source
  - `validation`: `["edition-membership","package","item-loc-budget"]`
  - `evidence`: sha256:fdda9c296302943a241fc477071bd52c2bb0f4680b7e0ca480ca5094a978f0cf@Artifacts/evidence/HFS-C-0058/acceptance.yaml

- [x] `HFS-C-0091` Generate and verify Community licensing, SBOM, and provenance.
  - `kind`: release implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"release_tool","ffi":"process_argv"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4600,"max_exclusive":5000}`
  - `design_ref`: §12.1 gate 1
  - `depends_on`: `[HFS-C-0039]`
  - `owned_paths`: `LICENSE`, `NOTICE`, `SECURITY.md`, `CONTRIBUTING.md`, `sbom/**`, `provenance/**`, `tools/release/license/**`, `tools/release/sbom/**`, `tests/release/licensing/**`, `tests/release/sbom/**`
  - `deliverable`: frozen OSI-approved first-party licensing, third-party notice/source-obligation inventory, SPDX SBOM, signed build/source provenance, and deterministic scanners/generators
  - `acceptance`: every first-party Community file has the frozen approved license, every dependency and shipped component appears exactly once with pinned digest and compatible license/source obligation, SPDX and signed provenance cover the complete source-to-package graph, malformed/missing/duplicate/unlicensed fixture components are rejected, and regeneration is byte-stable
  - `validation`: `["rust-build","rust-unit","package","item-loc-budget"]`
  - `evidence`: sha256:71279f433b27f7b1bea57815e9030bff5154aab70f89ec9ccb247cb7647739ef@Artifacts/evidence/HFS-C-0091/acceptance.yaml

- [x] `HFS-C-0092` Verify clean reproducible builds and source correspondence.
  - `kind`: release implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["cpp20","rust"],"artifact_role":"release_tool","ffi":"process_argv"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4400,"max_exclusive":5000}`
  - `design_ref`: §12.1 gate 1
  - `depends_on`: `[HFS-C-0039, HFS-C-0053, HFS-C-0091]`
  - `owned_paths`: `tools/release/reproduce/**`, `tools/release/correspondence/**`, `tests/release/reproducibility/**`, `tests/release/correspondence/**`, `Docs/releases/community/reproduction/**`
  - `deliverable`: clean public-source build orchestrator, normalization verifier, binary/package-to-source correspondence checker, and signed reproduction manifest
  - `acceptance`: two independent clean environments build only from the same public source tag and pinned public dependencies without Enterprise source, credentials, network callbacks, or proprietary blobs; normalized binaries and DEBs are bit-for-bit identical, package files trace to public source or proven generated inputs, and perturbation fixtures for hidden input, missing source, nondeterminism, or package substitution fail
  - `validation`: `["cpp-build","cpp-unit","rust-build","rust-unit","package","upgrade","item-loc-budget"]`
  - `evidence`: sha256:6da97d1f5c5c2758863a91d6a2348820d071eaca0d04941297c2f77ce71b8ab1@Artifacts/evidence/HFS-C-0092/acceptance.yaml

- [x] `HFS-C-0046` Accept the M4 measured-fast-path gate.
  - `kind`: milestone gate
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["cpp20","rust"],"artifact_role":"integration_test","ffi":"file_manifest"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1900,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0042, HFS-C-0043, HFS-C-0044, HFS-C-0045]`
  - `owned_paths`: `tests/acceptance/m4/**`, `Artifacts/evidence/HFS-C-0046/**`
  - `deliverable`: integrated Community optimization acceptance and evidence-backed optional-path deferral manifest
  - `acceptance`: each of io_uring, immutable local-NVMe passthrough, and adaptive hedged reads has a nonempty eligible success path with a statistically demonstrated improvement in at least one preregistered real workload or tail metric, no release-threshold regression elsewhere, and the complete POSIX/failure/security matrix plus single semantic implementation preserved; all optional-path decisions are bounded by `HFS-C-0045`
  - `validation`: `["cpp-build","cpp-unit","posix","fault","benchmark","item-loc-budget"]`
  - `evidence`: sha256:faa63ff12a7196fab524c3fd391fe9fc7f71d04600ca9209d631423b17d3d6af@Artifacts/evidence/HFS-C-0046/acceptance.yaml

- [x] `HFS-C-0053` Prove rolling upgrade and rollback compatibility.
  - `kind`: release gate
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"upgrade_validation","ffi":"process_argv"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":2600,"max_exclusive":5000}`
  - `design_ref`: §12.1 gate 9
  - `depends_on`: `[HFS-C-0037, HFS-C-0039, HFS-C-0040]`
  - `owned_paths`: `tests/release/HFS-C-0053/**`, `Artifacts/evidence/HFS-C-0053/**`
  - `deliverable`: supported-version upgrade/rollback compatibility manifest
  - `acceptance`: every supported prior minor upgrades and rolls back without format or availability violation
  - `validation`: `["package","upgrade","fault","item-loc-budget"]`
  - `evidence`: sha256:21a39eff923c0be59305f20d98e8c571434e1de1fed39226ce036d329c5a6f36@Artifacts/evidence/HFS-C-0053/acceptance.yaml

- [x] `HFS-C-0047` Prove publication under random crash and power cuts.
  - `kind`: release gate
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"fault_validation","ffi":"process_argv"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":2450,"max_exclusive":5000}`
  - `design_ref`: §12.1 gate 2
  - `depends_on`: `[HFS-C-0020, HFS-C-0040]`
  - `owned_paths`: `tests/release/HFS-C-0047/**`, `Artifacts/evidence/HFS-C-0047/**`
  - `deliverable`: publication crash/power-cut release-evidence manifest
  - `acceptance`: every write-publication boundary recovers to exactly one committed generation
  - `validation`: `["fault","item-loc-budget"]`
  - `evidence`: sha256:1f119e3721d4b878c89bc792686c0e00a2cc15f918c97238018f96a499f1e053@Artifacts/evidence/HFS-C-0047/acceptance.yaml

- [x] `HFS-C-0048` Prove namespace linearizability.
  - `kind`: release gate
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"independent_validator","ffi":"file_history"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3400,"max_exclusive":5000}`
  - `design_ref`: §12.1 gate 3
  - `depends_on`: `[HFS-C-0026, HFS-C-0040]`
  - `owned_paths`: `tests/release/HFS-C-0048/**`, `Artifacts/evidence/HFS-C-0048/**`
  - `deliverable`: namespace histories plus independent linearizability-checker report
  - `acceptance`: nonempty histories cover successful, failed, concurrent, retry-after-lost-reply, election, and partition cases for create, rename, link, and unlink, and the independent model accepts every history
  - `validation`: `["linearizability","fault","item-loc-budget"]`
  - `evidence`: sha256:85bef138714a3112ef09f5f24b5078a7b8c4bdaabe5179d456c99cde3879d336@Artifacts/evidence/HFS-C-0048/acceptance.yaml

- [x] `HFS-C-0049` Prove advertised one-node raid5 service HA.
  - `kind`: release gate
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"fault_validation","ffi":"process_argv"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":2900,"max_exclusive":5000}`
  - `design_ref`: §12.1 gate 4
  - `depends_on`: `[HFS-C-0026, HFS-C-0027, HFS-C-0040]`
  - `owned_paths`: `tests/release/HFS-C-0049/**`, `Artifacts/evidence/HFS-C-0049/**`
  - `deliverable`: one-node raid5 service-HA release-evidence manifest
  - `acceptance`: for each single storage-node identity in every Community topology advertised as service-HA, including two storage nodes with an independent witness and ordinary three-/four-node three-voter modes, acknowledged raid5 data remains readable, publication freezes until protection returns, repair completes when an eligible target exists, and no split brain occurs; 2/2 without a witness is explicitly excluded from service-HA rather than silently passed
  - `validation`: `["fault","distributed-repair","item-loc-budget"]`
  - `evidence`: sha256:d9ee9efefb86b441f6d6fdc9b9a933e96c849237560fd66bf82120f4c94ffaa1@Artifacts/evidence/HFS-C-0049/acceptance.yaml

- [x] `HFS-C-0051` Prove corruption detection and exact repair.
  - `kind`: release gate
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"fault_validation","ffi":"process_argv"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":2300,"max_exclusive":5000}`
  - `design_ref`: §12.1 gate 5
  - `depends_on`: `[HFS-C-0027, HFS-C-0040]`
  - `owned_paths`: `tests/release/HFS-C-0051/**`, `Artifacts/evidence/HFS-C-0051/**`
  - `deliverable`: corruption-injection corpus and exact-repair evidence manifest
  - `acceptance`: random shard-block corruption is detected and reconstruction matches the original BLAKE3 root
  - `validation`: `["fault","distributed-repair","item-loc-budget"]`
  - `evidence`: sha256:7e16c789b15c9032b4f8f4d41e235bd5c20ae81a8341d522ae536c9063ec9ce6@Artifacts/evidence/HFS-C-0051/acceptance.yaml

- [x] `HFS-C-0052` Prove watermark and repair-reserve enforcement.
  - `kind`: release gate
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"fault_validation","ffi":"process_argv"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":2200,"max_exclusive":5000}`
  - `design_ref`: §12.1 gate 6
  - `depends_on`: `[HFS-C-0038, HFS-C-0040, HFS-C-0084]`
  - `owned_paths`: `tests/release/HFS-C-0052/**`, `Artifacts/evidence/HFS-C-0052/**`
  - `deliverable`: watermark transition and repair-reserve evidence manifest
  - `acceptance`: every watermark fills and drains cleanly and foreground writes never consume repair reserve
  - `validation`: `["fault","community-production","item-loc-budget"]`
  - `evidence`: sha256:3ff08284b3b7a1b7b880b18d1fe03fee76e8644710b302dee8e799732bf3fc1f@Artifacts/evidence/HFS-C-0052/acceptance.yaml

- [x] `HFS-C-0056` Prove metadata checkpoint and Raft-tail recovery.
  - `kind`: release gate
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"recovery_validation","ffi":"process_argv"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3100,"max_exclusive":5000}`
  - `design_ref`: §12.1 gate 12
  - `depends_on`: `[HFS-C-0022, HFS-C-0026, HFS-C-0033, HFS-C-0040, HFS-C-0087]`
  - `owned_paths`: `tests/release/HFS-C-0056/**`, `Artifacts/evidence/HFS-C-0056/**`
  - `deliverable`: Community 2/2, external-witness, and three-voter replacement checkpoint-plus-Raft-tail recovery manifest
  - `acceptance`: for every supported Community voter mode, replacement voters restore checkpoint plus Raft tail under the documented quorum rules, rotate/fence epochs where required, and reconcile every referenced manifest and shard before writable service resumes
  - `validation`: `["disaster-recovery","Raft-fault","item-loc-budget"]`
  - `evidence`: sha256:31af2cefacb8adcafa64a1443d12ba86456adcabb2d47bf3db6ded75d6a90117@Artifacts/evidence/HFS-C-0056/acceptance.yaml

- [x] `HFS-C-0057` Prove newest-backup empty-cluster restore.
  - `kind`: release gate
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"recovery_validation","ffi":"process_argv"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":2600,"max_exclusive":5000}`
  - `design_ref`: §12.1 gate 12
  - `depends_on`: `[HFS-C-0040, HFS-C-0087]`
  - `owned_paths`: `tests/release/HFS-C-0057/**`, `Artifacts/evidence/HFS-C-0057/**`
  - `deliverable`: newest-backup empty-cluster restore report with RPO/RTO
  - `acceptance`: every namespace/content root verifies, scheduled-backup metadata RPO is at most 24 hours, and measured RPO/RTO is published
  - `validation`: `["disaster-recovery","item-loc-budget"]`
  - `evidence`: sha256:90b99f55ae85f68b2c4ef049c5b67afc46c1c852962d24b10f95312d2aee3036@Artifacts/evidence/HFS-C-0057/acceptance.yaml

- [x] `HFS-C-0059` Prove two-node REP2 manifest recovery.
  - `kind`: release gate
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"fault_validation","ffi":"process_argv"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":2200,"max_exclusive":5000}`
  - `design_ref`: §12.1 gate 14
  - `depends_on`: `[HFS-C-0025, HFS-C-0026, HFS-C-0040]`
  - `owned_paths`: `tests/release/HFS-C-0059/**`, `Artifacts/evidence/HFS-C-0059/**`
  - `deliverable`: two-node REP2 manifest-recovery evidence manifest
  - `acceptance`: files with REP2 manifests remain consistent after either payload-domain loss and expose the documented quorum/read state
  - `validation`: `["fault","distributed-layout","item-loc-budget"]`
  - `evidence`: sha256:1a91251e8d8bd1fd89f9a7245b87859958e0a1dbe9ec9ead922cd422a1ad1b29@Artifacts/evidence/HFS-C-0059/acceptance.yaml

- [x] `HFS-C-0102` Validate the dynamic BFS Master execution projection.
  - `kind`: validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"python","allowed":["python"],"artifact_role":"Repository-local execution-control validation only; never linked into or shipped with the HarnessFS product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4400,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0009]`
  - `owned_paths`: `tools/harnessfs_execution_controller.py`, `tools/harnessfs_execution_authority.py`, `tests/test_harnessfs_execution_controller.py`
  - `deliverable`: append-only generation-7 authority and regression proof that Blueprint, Gantt, Master integration, and worker claim admission share one dynamic BFS projection over the complete dependency-clear frontier
  - `acceptance`: every accepted item is layer 0, active claims form the second projection segment, every remaining unfinished layer equals one plus its deepest direct dependency, item blocks and Gantt rows physically follow the common priority, same-layer downstream leverage precedes stable ID, conflict filtering happens only after the full dependency-clear frontier is known, only the canonical Master/controller may reorder the SSOT, the control-plane validation item does not block product admission, repeated refresh is byte-stable, all old WAL bytes remain unchanged, and the full controller plus authority suites pass without canonical product changes
  - `validation`: `["item-loc-budget"]`
  - `evidence`: sha256:85d7c8aa2d1ea217013964e6e64f54fdd12a73367abcb96a1facf6dee19d514c@Artifacts/evidence/HFS-C-0102/acceptance.yaml

- [x] `HFS-C-0105` Validate generated authority-output LOC separation.
  - `kind`: validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"python","allowed":["python"],"artifact_role":"Repository-local execution-control validation only; never linked into or shipped with the HarnessFS product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4800,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0104]`
  - `owned_paths`: `tools/harnessfs_execution_controller.py`, `tools/harnessfs_execution_authority.py`, `tools/harnessfs_loc_auditor.py`, `tests/test_harnessfs_execution_controller.py`
  - `deliverable`: append-only generation-10 control-plane accounting that preserves every historical item lineage while independently auditing reproducible generated authority output outside product PLOC
  - `acceptance`: the failed HFS-C-0104 v1 transition remains immutable; v2 records exact physical additions and deletions, pins the controller generator digest, charges zero product PLOC only for byte-reproducible acceptance-manifest and checklist/evidence/count/status output, continues counting executable registry payloads and every generator/input/template/test, recovers an orphan preparation without duplicate lineage, and passes the full controller and authority suites
  - `validation`: `["item-loc-budget"]`
  - `evidence`: sha256:d4080bb7ff1e681dd905b5915c711f3be964ac5dc3f236cedf64864c393ea3bd@Artifacts/evidence/HFS-C-0105/acceptance.yaml

## 4. M1 — One-Host Laboratory

- [x] `HFS-C-0001` Freeze the C++20 build and validation entry points.
  - `kind`: infrastructure
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["cpp20","rust"],"artifact_role":"build_infrastructure","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":2600,"max_exclusive":5000}`
  - `depends_on`: `[]`
  - `owned_paths`: `tools/build/**`, `src/build_smoke.cc`, `tests/cpp/build_smoke.cc`, `Docs/decisions/build_system.md`
  - `deliverable`: reproducible clean C++20 product and Rust independent-tool configure, build, and unit-test profiles with pinned dependency policy
  - `acceptance`: Master proves the claim-card bootstrap argv on a clean tree, appends complete `cpp-build`/`cpp-unit`/`rust-build`/`rust-unit` entries to the versioned registry, and freezes a module self-registration contract so later item-local manifests require no undeclared shared-build-file edits
  - `registers_profiles`: `["cpp-build", "cpp-unit", "rust-build", "rust-unit"]`
  - `validation`: `["item-loc-budget"]`
  - `evidence`: sha256:f79bd9b04996b8a9fdb0419189660862611441244a7cccf28cf38b027d5773aa@Artifacts/evidence/HFS-C-0001/acceptance.yaml

- [x] `HFS-C-0002` Freeze persistent, wire, receipt, placement-map, and Raft-command schemas.
  - `kind`: specification and implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["cpp20","rust"],"artifact_role":"schema_and_product_binding","ffi":"versioned_schema"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4550,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0001]`
  - `owned_paths`: `schemas/**`, `include/harnessfs/format/**`, `tests/fixtures/formats/**`, `tests/cpp/format/**`
  - `deliverable`: independently versioned schemas with compatibility and malformed-input rules
  - `acceptance`: deterministic golden vectors round-trip and incompatible versions fail explicitly
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:4f7193b6f15f0143eb19020ef1114e1032dcc9536570dd14b44a1e1c70871b4d@Artifacts/evidence/HFS-C-0002/acceptance.yaml

- [x] `HFS-C-0003` Implement REP2/REP3 and COLD XOR/PQ codecs.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["c11","cpp20"],"artifact_role":"product","ffi":"c_abi:isa_l_blake3"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4050,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0001, HFS-C-0002]`
  - `owned_paths`: `include/harnessfs/codec/**`, `src/codec/**`, `tests/cpp/codec/**`
  - `deliverable`: ISA-L-backed codecs with a portable reference implementation and frozen matrix identifiers
  - `acceptance`: production and portable codecs produce compatible deterministic shards for every supported geometry
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:9b07c99141117c8c1b6a720d619754176f5d7f3dd83234e3103cda2725275b94@Artifacts/evidence/HFS-C-0003/acceptance.yaml

- [x] `HFS-C-0004` Prove codec erasure and corruption behavior.
  - `kind`: validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"test","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3950,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0003]`
  - `owned_paths`: `tests/property/codec/**`, `tests/fuzz/codec/**`, `tests/fixtures/codec/**`
  - `deliverable`: property tests for REP2/REP3 and every COLD `k=2..4,m=1..2` geometry
  - `acceptance`: arbitrary generated payloads survive all allowed erasure/corruption combinations and reject unverified bytes
  - `registers_profiles`: `["codec-property"]`
  - `validation`: `["cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:6f327a8866d9569d2cf16d89968be539a1b40ecf44ff9ebdd2b1410b719c5875@Artifacts/evidence/HFS-C-0004/acceptance.yaml

- [x] `HFS-C-0005` Accept the heterogeneous-capacity planner baseline.
  - `kind`: validation
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"validation-only acceptance of frozen bootstrap/reference assets; no implementation change","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1200,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0097]`
  - `owned_paths`: `Artifacts/evidence/HFS-C-0005/**`
  - `deliverable`: digest-pinned acceptance record for the existing Python capacity planner and tests as read-only bootstrap/reference assets, separated from future C++20 product implementation
  - `acceptance`: the claim card freezes `tools/hfs_plan.py` and `tests/test_hfs_plan.py` as individually justified read-only fixtures and records their baseline blob digests; without modifying either file, all existing planner unit cases pass, the six-node raid6 smoke remains a read-only Enterprise sizing calculation, every `N >= 5` output is conspicuously plan-only/runtime-unvalidated, no result authorizes membership, device formatting, repair certification, or runtime support, and no generated cache file remains; any required planner change must use a new bounded Rust validator/reference-tool item or the existing C++20 product-planning items, with these Python blobs retained only as a read-only differential oracle
  - `validation`: `["planner-unit","planner-smoke","planner-clean","planner-reference","item-loc-budget"]`
  - `evidence`: sha256:2faad8af20645cdf05f60cf888d476b3c9444f6f5a7fb68dcbebf38af5a9f1a9@Artifacts/evidence/HFS-C-0005/acceptance.yaml

- [x] `HFS-C-0006` Compile finite placement-group tables.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product_and_tool","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4650,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0001, HFS-C-0002, HFS-C-0005]`
  - `owned_paths`: `include/harnessfs/placement/**`, `src/placement/**`, `tools/pg_compile/**`, `tests/cpp/placement/**`
  - `deliverable`: deterministic heterogeneous-capacity PG planning tables for arbitrary `N` plus runtime-certifiable Community tables only for two through four nodes
  - `acceptance`: arbitrary-`N` planning output honors one-shard-per-node, per-device capacity, bounded width, load-skew, and policy-geometry invariants, but only exhaustive two-, three-, and four-node tables may carry Community runtime/release certification; every `N >= 5` table is plan-only, cannot enter the Community membership/runtime registry, and exposes no service, HA, or repair-certification claim
  - `registers_profiles`: `["placement-property"]`
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:e0fe4ec33fe033c276d9e7570e4326b3001df6782aa9bbdbd27ff0f257f29d2a@Artifacts/evidence/HFS-C-0006/acceptance.yaml

- [x] `HFS-C-0007` Certify declared host and device repair flows.
  - `kind`: implementation and validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["cpp20","rust"],"artifact_role":"product_and_validator","ffi":"file_manifest"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4600,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0006]`
  - `owned_paths`: `schemas/repair/**`, `include/harnessfs/repair/**`, `src/repair/**`, `tests/property/repair/**`
  - `deliverable`: grouped bipartite repair-flow analyzer for arbitrary plans and runtime certificates for every advertised Community failure class
  - `acceptance`: the analyzer may report feasibility or precise non-certification for arbitrary `N`, but signed runtime/release certificates exhaust only the two-to-four-node Community topology, layout, host-loss, and device-loss matrix and prove survivor placement plus byte limits; every `N >= 5` result is explicitly planning-only and cannot satisfy a Community self-healing, runtime, or release gate
  - `registers_profiles`: `["repair-flow-property"]`
  - `validation`: `["cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:54fca9e72cdca7e00e6e479dcaebcab01d7bb19fb369bd20ae197b24a14678e0@Artifacts/evidence/HFS-C-0007/acceptance.yaml

- [x] `HFS-C-0008` Build the deterministic model replay kernel.
  - `kind`: implementation and validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"independent_model","ffi":"file_fixture"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3250,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0001, HFS-C-0002, HFS-C-0099]`
  - `owned_paths`: `model/core/**`, `tests/model/core/**`, `tests/fixtures/model/core/**`
  - `deliverable`: deterministic command/value encoding, replay clock, identity allocation, and byte-stable core state container
  - `acceptance`: identical core commands, seeds, and clocks yield byte-identical values and stable response identities, while malformed or version-incompatible commands fail explicitly
  - `validation`: `["rust-build","rust-unit","item-loc-budget"]`
  - `evidence`: sha256:14cdd86bd7a29f2f861b564b0f2434c046509965a7a646597da008d2fd46f871@Artifacts/evidence/HFS-C-0008/acceptance.yaml

- [x] `HFS-C-0009` Accept the M0 formats-and-model gate.
  - `kind`: milestone gate
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["cpp20","rust"],"artifact_role":"integration_test","ffi":"file_manifest"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1550,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0004, HFS-C-0005, HFS-C-0007, HFS-C-0065]`
  - `owned_paths`: `tests/acceptance/m0/**`, `Artifacts/evidence/HFS-C-0009/**`
  - `deliverable`: integrated M0 acceptance manifest
  - `acceptance`: arbitrary payload survival, corruption rejection, exhaustive two-to-four-node Community placement/repair certification, arbitrary-`N` plan-only labeling, and byte-identical replay all pass together
  - `validation`: `["planner-unit","planner-smoke","planner-clean","cpp-build","cpp-unit","codec-property","placement-property","repair-flow-property","model-replay","item-loc-budget"]`
  - `evidence`: sha256:6080ebb665391dd21f565085c2d15436b750cb8ec866cb8b5b284afa334a4e9d@Artifacts/evidence/HFS-C-0009/acceptance.yaml

- [x] `HFS-C-0010` Establish `hfsd` lifecycle and canonical RPC framing.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3700,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0009]`
  - `owned_paths`: `include/harnessfs/rpc/frame/**`, `include/harnessfs/rpc/version/**`, `include/harnessfs/rpc/service/**`, `src/daemon/core/**`, `src/rpc/frame/**`, `src/rpc/version/**`, `src/rpc/service/**`, `tests/cpp/rpc/core/**`
  - `deliverable`: one `hfsd` lifecycle, canonical versioned frame codec, and loopback service dispatch
  - `acceptance`: startup, orderly and forced shutdown, loopback request/response, version negotiation, complete epoch/operation/deadline/session/generation/length/CRC frames, and malformed-frame rejection pass without unbounded allocation
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:15251455bd61481ae4a4c0a55aefe56ed66ece2a06dd8c3173f95f40b6d0fca1@Artifacts/evidence/HFS-C-0010/acceptance.yaml

- [x] `HFS-C-0011` Implement append, seal, and read for immutable segments.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4300,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0002, HFS-C-0003, HFS-C-0067]`
  - `owned_paths`: `include/harnessfs/store/segment/**`, `src/store/segment/**`, `tests/cpp/store/segment/**`
  - `deliverable`: checksummed temporary append, durable sealing, immutable 256 MiB segments, record lookup, and verified reads
  - `acceptance`: a healthy append seals and reads byte-identically; incomplete temporary objects stay invisible, sealed headers/footers delimit every record, and injected header or payload corruption is detected before bytes are returned
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:44bd3ab75689a852cfe6e3896f603eea1f88ab498985340c0e712ae4c77bb9ed@Artifacts/evidence/HFS-C-0011/acceptance.yaml

- [x] `HFS-C-0012` Implement the low-level FUSE mount core and file handles.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["c11","cpp20"],"artifact_role":"product","ffi":"c_abi:libfuse_syscall"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4150,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0065, HFS-C-0067, HFS-C-0068]`
  - `owned_paths`: `include/harnessfs/client/core/**`, `src/client/core/**`, `src/client/mount/**`, `tests/cpp/client/core/**`
  - `deliverable`: libfuse low-level mount lifecycle, request dispatcher, regular-file open/read/write handles, and generation-aware core cache
  - `acceptance`: a model-backed regular file opens, reads, writes, closes, and remounts through the low-level dispatcher with stable request ownership and inode generation; unsupported core flags return documented errors
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:43984254ec33d523008637ff28ffa3e19cac1ec983ee3eaba757cd31e0a46f03@Artifacts/evidence/HFS-C-0012/acceptance.yaml

- [x] `HFS-C-0013` Implement COW file versions and atomic manifest publication.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3950,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0002, HFS-C-0012, HFS-C-0065, HFS-C-0068]`
  - `owned_paths`: `include/harnessfs/file/core/**`, `src/file/core/**`, `tests/cpp/publication/core/**`
  - `deliverable`: immutable extents, generation construction, and atomic old-or-new manifest-root publication core
  - `acceptance`: nonempty healthy and interrupted core-publication histories expose exactly one whole receipted generation, never a mixture; uncommitted extents and roots remain unreachable, and implementation traces agree with the publication reference model
  - `validation`: `["cpp-build","cpp-unit","model-replay","item-loc-budget"]`
  - `evidence`: sha256:98e670c074ac8e3d676870b918f4afc9beffeb64e992c7cc0132224ea8919bca@Artifacts/evidence/HFS-C-0013/acceptance.yaml

- [x] `HFS-C-0014` Protect manifest objects and durable receipts.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4500,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0013, HFS-C-0068]`
  - `owned_paths`: `include/harnessfs/manifest/**`, `src/manifest/**`, `tests/cpp/manifest/**`
  - `deliverable`: REP2/REP3 manifest blocks with durable receipts and reachability rules
  - `acceptance`: a fully receipted protected manifest commits and reads successfully, while an unprotected or unreachable manifest root cannot enter an inode
  - `registers_profiles`: `["manifest-fault"]`
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:745adabcb2a19132c67ff4c452e0d91129afb3b30a8c95e697445be5e7699218@Artifacts/evidence/HFS-C-0014/acceptance.yaml

- [x] `HFS-C-0015` Implement PG-sharded locator journals.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4600,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0006, HFS-C-0014, HFS-C-0068]`
  - `owned_paths`: `include/harnessfs/locator/**`, `src/locator/**`, `tests/cpp/locator/**`
  - `deliverable`: CAS-updated physical locators with epoch-pinned old versions and durable checkpoints
  - `acceptance`: a healthy relocation seals a new encoding, atomically advances its locator and remains readable while pinned old readers finish; it never rewrites file manifests, and stale locator epochs cannot publish
  - `registers_profiles`: `["locator-replay"]`
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:856754c77667e8eba2628052c0d30871f60bafe59c75efa985d34735d17cba5b@Artifacts/evidence/HFS-C-0015/acceptance.yaml

- [x] `HFS-C-0016` Implement MVCC namespace metadata.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4200,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0065, HFS-C-0067, HFS-C-0071]`
  - `owned_paths`: `include/harnessfs/namespace/core/**`, `src/namespace/core/**`, `src/client/namespace_backend/HFS-C-0016.*`, `tests/cpp/namespace/core/**`
  - `deliverable`: Raft-sequence-indexed inode/dentry MVCC core with atomic create, lookup, version visibility, and client-backend dispatch
  - `acceptance`: nonempty create, lookup, concurrent-update, lost-reply, leader-change, stale-generation, and restart histories agree with the namespace/session models and expose only a single committed sequence per result
  - `validation`: `["cpp-build","cpp-unit","model-replay","item-loc-budget"]`
  - `evidence`: sha256:56a765aeedf638472d14607586ff64e361d07d88c96345fccfe6dfcd0e251e63@Artifacts/evidence/HFS-C-0016/acceptance.yaml

- [x] `HFS-C-0017` Implement the crash-safe segment cleaner.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4600,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0014, HFS-C-0015, HFS-C-0068, HFS-C-0076]`
  - `owned_paths`: `include/harnessfs/gc/cleaner/**`, `src/gc/cleaner/**`, `tests/cpp/gc/cleaner/**`
  - `deliverable`: restart-safe live-record copying and proof-gated reclamation
  - `acceptance`: a healthy run copies live records, commits locator updates, and reclaims an eligible segment; crashes at every cut point leak at most reclaimable space and never remove reachable data
  - `registers_profiles`: `["cleaner-fault"]`
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:5e116dc272079f93cb15f8b56f61ffe67f648bc6170eb9522078c271e21ad16a@Artifacts/evidence/HFS-C-0017/acceptance.yaml

- [x] `HFS-C-0018` Deliver the one-host operator CLI.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4250,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0014, HFS-C-0015, HFS-C-0017, HFS-C-0071, HFS-C-0076]`
  - `owned_paths`: `include/harnessfs/control/**`, `src/cli/**`, `src/control/**`, `tests/cpp/cli/**`
  - `deliverable`: plan-first `init`, `mount`, `status`, `scrub`, and `fsck`
  - `acceptance`: commands are idempotent where required, destructive actions show exact identity and intent, and item-local command/control extensions can self-register without editing an undeclared shared dispatcher
  - `registers_profiles`: `["CLI-integration"]`
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:1a4495889656a81d3985ede1353d3c2aae2a0570641cbcb2e3bdc62ebeefdf99@Artifacts/evidence/HFS-C-0018/acceptance.yaml

- [x] `HFS-C-0019` Qualify one-host POSIX behavior.
  - `kind`: validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["cpp20","rust"],"artifact_role":"validation_tool","ffi":"process_argv"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3700,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0018, HFS-C-0071, HFS-C-0073, HFS-C-0076]`
  - `owned_paths`: `tests/posix/**`, `Artifacts/evidence/HFS-C-0019/**`
  - `deliverable`: reviewed fsx and xfstests generic-subset execution with explicit FUSE exclusions
  - `acceptance`: the claim card freezes nonempty operation/test inventories and repetitions covering every POSIX/resource behavior assigned by Design §11; every included case passes, and every exclusion maps to a documented non-goal or kernel limitation rather than silently dropping a contract
  - `registers_profiles`: `["posix"]`
  - `validation`: `["item-loc-budget"]`
  - `evidence`: sha256:0abb4add8a2dbc8d01e797d60aeca198cbbcb44f7ea0e3d2ac89f29b96c6e9c9@Artifacts/evidence/HFS-C-0019/acceptance.yaml

- [x] `HFS-C-0020` Inject crashes at every publication and cleanup cut point.
  - `kind`: validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"fault_tool","ffi":"process_argv"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3750,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0014, HFS-C-0015, HFS-C-0017, HFS-C-0073, HFS-C-0076]`
  - `owned_paths`: `tests/fault/publication/**`, `Artifacts/evidence/HFS-C-0020/**`
  - `deliverable`: exhaustive bounded crash/restart matrix for publication, checkpoint, and cleaning transitions
  - `acceptance`: every recovered visible file is exactly an old or new committed version
  - `registers_profiles`: `["fault"]`
  - `validation`: `["item-loc-budget"]`
  - `evidence`: sha256:46dee909c4bc2b47c4e6cf4c0779af7fd7cacc4688ef4994fa1a4b0f6445ac74@Artifacts/evidence/HFS-C-0020/acceptance.yaml

- [x] `HFS-C-0021` Accept the M1 one-host laboratory gate.
  - `kind`: milestone gate
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["cpp20","rust"],"artifact_role":"integration_test","ffi":"file_manifest"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1550,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0019, HFS-C-0020, HFS-C-0103, HFS-C-0104]`
  - `owned_paths`: `tests/acceptance/m1/**`, `Artifacts/evidence/HFS-C-0021/**`
  - `deliverable`: integrated one-host correctness and crash-recovery evidence
  - `acceptance`: POSIX, restart, publication, locator, MVCC, and cleaner gates pass from a clean one-host deployment
  - `validation`: `["cpp-build","cpp-unit","storage-restart","mount-smoke","publication-model","manifest-fault","locator-replay","model-replay","cleaner-fault","CLI-integration","one-host-deployment","posix","fault","item-loc-budget"]`
  - `evidence`: sha256:89a73c1115eece18d20e69c080fa58ca1741bbd63eaa9261797bdeadb502b8e3@Artifacts/evidence/HFS-C-0021/acceptance.yaml

- [x] `HFS-C-0022` Implement metadata Raft persistence and 2/2 election core.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4300,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0016, HFS-C-0021]`
  - `owned_paths`: `include/harnessfs/raft/core/**`, `src/raft/core/**`, `tests/cpp/raft/core/**`
  - `deliverable`: durable Raft log/state, replay, election, and strict 2/2 CP voter core
  - `acceptance`: nonempty healthy, crash, torn-state, restart, election, stale-term, and 2/2 quorum-loss cases preserve committed-log safety, elect at most one leader per term, and refuse mutation without both voters
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:460efc25c8bdaeee1fcebe9f82c1b3ed5aa657fddb81dd25a383f1a0be78a4d7@Artifacts/evidence/HFS-C-0022/acceptance.yaml

- [x] `HFS-C-0023` Implement sessions and durable request deduplication.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4250,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0077]`
  - `owned_paths`: `include/harnessfs/session/**`, `src/session/**`, `tests/cpp/session/**`
  - `deliverable`: fenced sessions with bounded durable result replay
  - `acceptance`: a valid session commits and replays successful mutations, advances a durable contiguous ACK floor, and compacts only after the documented fence/tombstone rules; retries across lost replies and leader changes never double-commit or become ambiguous
  - `registers_profiles`: `["session-model"]`
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:1b6589af45555deb44e921638b3cb24e37913d04f49b006557adf1fb4e272045@Artifacts/evidence/HFS-C-0023/acceptance.yaml

- [x] `HFS-C-0024` Implement authenticated identity mapping and CA rotation.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3500,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0023]`
  - `owned_paths`: `include/harnessfs/security/identity/**`, `include/harnessfs/security/ca/**`, `src/security/identity/**`, `src/security/ca/**`, `tests/cpp/security/identity/**`, `tests/cpp/security/ca/**`
  - `deliverable`: authenticated numeric identity mapping and Raft-committed, overlap-bounded cluster CA rotation
  - `acceptance`: valid short-lived identities and certificates map deterministically; unknown, malformed, wrong-cluster, expired, revoked, and old-CA credentials past the committed boundary fail before authorization, while a planned overlap rotation preserves healthy authenticated service
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:3f44ae2069bdb5ca38b52ba8047e82150c64d6ff06fb06b58e9132e15f4e2593@Artifacts/evidence/HFS-C-0024/acceptance.yaml

- [x] `HFS-C-0025` Enforce fully protected HOT records.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4200,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0003, HFS-C-0006, HFS-C-0068, HFS-C-0079]`
  - `owned_paths`: `include/harnessfs/distributed/hot/**`, `src/distributed/hot/**`, `tests/cpp/distributed/hot/**`
  - `deliverable`: topology-appropriate REP2/REP3 HOT records with all-member durable-receipt admission
  - `acceptance`: across the frozen two-, three-, and four-node matrix, every applicable REP2/REP3 layout has a nonempty successful publish/read case after all required durable receipts; unavailable or under-policy PG/device sets fail explicitly, and no stale epoch or missing receipt can publish or silently lower replication
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:1a33e27790b88c0b731862a321ce155198006bf78badc0d2e4c003b6ec419944@Artifacts/evidence/HFS-C-0025/acceptance.yaml

- [x] `HFS-C-0026` Prove leader failover and minority self-fencing.
  - `kind`: implementation and validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["cpp20","rust"],"artifact_role":"product_and_validator","ffi":"file_history"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4300,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0077, HFS-C-0079, HFS-C-0080]`
  - `owned_paths`: `tests/fault/failover/**`, `tests/linearizability/**`, `Artifacts/evidence/HFS-C-0026/**`
  - `deliverable`: Community majority recovery, minority write refusal, and bounded client reconnection
  - `acceptance`: modeled nonempty histories are linearizable across elections, partitions, lost replies, callback loss, and stale credentials for 2/2 CP, two storage nodes plus an independent witness, and ordinary three-voter modes; every advertised majority resumes within the frozen failover/reconnection deadline, 2/2 quorum loss reports the documented stopped state, and no minority ever resumes mutation or cached write access
  - `registers_profiles`: `["linearizability"]`
  - `validation`: `["fault","item-loc-budget"]`
  - `evidence`: sha256:f538ae0b3db1b13ce108890bbb9986c5dce5b1ae8729c089cc485a5774efd713@Artifacts/evidence/HFS-C-0026/acceptance.yaml

- [x] `HFS-C-0027` Implement scrub, damage detection, and source verification.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4100,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0007, HFS-C-0015, HFS-C-0017, HFS-C-0080]`
  - `owned_paths`: `include/harnessfs/repair/scrub/**`, `include/harnessfs/repair/verify/**`, `src/repair/scrub/**`, `src/repair/verify/**`, `tests/cpp/repair/scrub/**`, `tests/cpp/repair/verify/**`
  - `deliverable`: scheduled and operator-invoked scrub with missing/corrupt-shard detection and checksum/root-verified repair-source selection
  - `acceptance`: healthy scrub makes bounded positive progress without mutation, every declared missing or corrupt shard is identified, unverified sources are rejected, and at least one valid source or exact non-repairable reason is produced for every frozen HOT/COLD loss case
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:56ebc3bf61474a0123de9bc37fdcd963b15846b30486f2153b48f5a7fbca7934@Artifacts/evidence/HFS-C-0027/acceptance.yaml

## 5. M2 — Community Two-to-Four-Node HA

- [x] `HFS-C-0028` Make destructive operations content-addressed and plan-first.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4500,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0018, HFS-C-0082]`
  - `owned_paths`: `schemas/plan/**`, `include/harnessfs/plan/**`, `src/plan/**`, `src/cli/extensions/HFS-C-0028/**`, `src/control/extensions/HFS-C-0028/**`, `tests/cpp/plan/**`
  - `deliverable`: immutable operation plans bound to cluster, device identity, baseline, and expected movement
  - `acceptance`: a fresh matching plan executes exactly once after identity-safe confirmation; stale, mismatched, unplanned, or replayed requests fail before mutation
  - `validation`: `["cpp-build","cpp-unit","CLI-integration","item-loc-budget"]`
  - `evidence`: sha256:3c4699e9ff49df249724694e956ad4915dd14aa2baec578a90603ee91cf1b7e7@Artifacts/evidence/HFS-C-0028/acceptance.yaml

- [x] `HFS-C-0029` Accept the M2 Community HA gate.
  - `kind`: milestone gate
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["cpp20","rust"],"artifact_role":"integration_test","ffi":"file_manifest"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":2150,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0026, HFS-C-0028, HFS-C-0082]`
  - `owned_paths`: `tests/acceptance/m2/**`, `Artifacts/evidence/HFS-C-0029/**`
  - `deliverable`: integrated two-to-four-node Community HA and security evidence
  - `acceptance`: the frozen matrix separately proves two-node 2/2 CP, two storage nodes plus an independent witness, three-node three-voter, and four-node three-voter behavior; every advertised single-node service-HA topology loses no acknowledged data, all layouts obey their exact readable/writable/self-healing contract, every accepted namespace history is linearizable, and stale term/session/certificate/epoch credentials, lost callbacks, and minority partitions authorize no cache use, write, repair, deletion, or publication
  - `validation`: `["cpp-build","cpp-unit","Raft-fault","session-model","fencing-fault","distributed-layout","fault","linearizability","distributed-repair","CLI-integration","item-loc-budget"]`
  - `evidence`: sha256:05d556eb7804bd4dc4c467403453f15b8ad65ece0368eaa35484db2ae8648979@Artifacts/evidence/HFS-C-0029/acceptance.yaml

- [x] `HFS-C-0030` Deliver the production coldifier and bounded-width layouts.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4700,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0029, HFS-C-0080, HFS-C-0082]`
  - `owned_paths`: `include/harnessfs/coldifier/**`, `src/coldifier/**`, `tests/cpp/coldifier/**`
  - `deliverable`: HOT-to-COLD conversion with immutable generations for every applicable two-to-four-node Community layout
  - `acceptance`: positive-progress conversion completes for `2+1`, `3+1`, and `2+2`, preserves manifest identity, never exposes an incomplete or under-protected locator, leaves REP2/REP3-only cases explicit, and resumes idempotently after daemon or leader restart
  - `registers_profiles`: `["coldifier-fault"]`
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:da6de49673e0692587c5a0870cce4fad5c8ef27da9bad9c28189eb212f712394@Artifacts/evidence/HFS-C-0030/acceptance.yaml

- [x] `HFS-C-0031` Model per-device topology and exact stranded capacity.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4100,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0005, HFS-C-0006, HFS-C-0007, HFS-C-0029]`
  - `owned_paths`: `include/harnessfs/topology/device/**`, `src/topology/device/**`, `tests/cpp/topology/device/**`
  - `deliverable`: per-device capacity and placement accounting with exact stranded-space diagnostics without changing node failure domains
  - `acceptance`: heterogeneous multi-device two-to-four-node and adversarial topologies match planner bounds and PG certificates, preserve one shard per node and device eligibility, and report byte-exact usable, consumed, and stranded capacity for every device and host failure domain
  - `validation`: `["planner-unit","cpp-unit","placement-property","item-loc-budget"]`
  - `evidence`: sha256:4fb3c0af4658f0c353a2662842657b91dfbf732b65e84b26f2c84c9a1d25235a@Artifacts/evidence/HFS-C-0031/acceptance.yaml

- [x] `HFS-C-0033` Implement O(1) MVCC snapshots and retention.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4650,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0014, HFS-C-0016, HFS-C-0029]`
  - `owned_paths`: `include/harnessfs/snapshot/**`, `src/snapshot/**`, `tests/cpp/snapshot/**`
  - `deliverable`: immutable namespace sequence pins with manifest and metadata retention
  - `acceptance`: on every Community topology a snapshot atomically pins and later reads the selected namespace sequence, creation remains O(1) in namespace size, deletion releases retention after all other pins, and compaction, repair, rebalance, upgrade, or restart never removes a retained version
  - `registers_profiles`: `["snapshot-fault"]`
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:44314c7a71be7375bec455f7738d48b7b0d98ac829fe5be531ae69bccff21c30@Artifacts/evidence/HFS-C-0033/acceptance.yaml

- [x] `HFS-C-0034` Implement verified immutable rebalance relocation.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4650,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0015, HFS-C-0017, HFS-C-0033, HFS-C-0082]`
  - `owned_paths`: `include/harnessfs/rebalance/**`, `src/rebalance/**`, `tests/cpp/rebalance/**`
  - `deliverable`: restart-safe immutable relocation to eligible targets with verification and atomic locator advance
  - `acceptance`: a positive rebalance plan moves and verifies an eligible generation, advances only its locator without rewriting file manifests, respects placement/reserve limits, and resumes idempotently after crash or membership change while pinned old readers remain valid
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:8dad0ed190b707b448915a6291bf88443fd8c55551c50622819dcd5f1090f9da@Artifacts/evidence/HFS-C-0034/acceptance.yaml

- [x] `HFS-C-0035` Export a content-addressed backup root and inventory.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4250,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0014, HFS-C-0033, HFS-C-0085]`
  - `owned_paths`: `include/harnessfs/backup/export/**`, `include/harnessfs/backup/inventory/**`, `src/backup/export/**`, `src/backup/inventory/**`, `src/cli/extensions/HFS-C-0035/**`, `src/control/extensions/HFS-C-0035/**`, `tests/cpp/backup/export/**`
  - `deliverable`: immutable backup root binding a namespace sequence to its checkpoint or checkpoint-plus-exact-Raft-tail, cluster UUID, feature/policy/identity state, complete logical-object inventory, and resumable content-addressed full export
  - `acceptance`: a nonempty backup atomically pins one namespace sequence and its exact metadata-recovery boundary, identities, policies, and features; derives each inventory entry from checksum-verified replicas or reconstructed shards; enumerates every reachable metadata/content object exactly once; exports byte-verified objects without changing the live cluster; resumes after interruption; and emits a deterministic inventory whose missing, corrupt, extra, wrong-cluster, or boundary-inconsistent objects fail verification
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:d071a60e070f401fd7d63dadb4cec922fef8f68afc7baa210e5cddd9014f9e11@Artifacts/evidence/HFS-C-0035/acceptance.yaml

- [x] `HFS-C-0036` Freeze the public Community edition boundary and extension ABI.
  - `kind`: specification and implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["c11","cpp20"],"artifact_role":"product_extension_abi","ffi":"versioned_c_abi"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4750,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0022, HFS-C-0023, HFS-C-0028, HFS-C-0029]`
  - `owned_paths`: `include/harnessfs/edition/**`, `src/edition/community/**`, `src/raft/membership/extensions/HFS-C-0036/**`, `src/cli/extensions/HFS-C-0036/**`, `src/control/extensions/HFS-C-0036/**`, `tests/cpp/edition/community/**`, `Docs/decisions/edition_extension_abi.md`
  - `deliverable`: open-source default-deny edition decision interface, stable public extension ABI, and quorum-enforced official Community two-to-four-storage-node admission without a private entitlement verifier
  - `acceptance`: the built-in public implementation admits storage nodes two through four, does not count clients or metadata-only witnesses, preserves identity-safe one-for-one replacement without net expansion, and returns the same stable plan-only `enterprise_required` result for node five, later net expansion, or a storage-role conversion before Raft membership, device formatting, shard placement, or any mutation through CLI and direct RPC; ABI/version/malformed-extension tests prove an absent, incompatible, failed, or untrusted extension remains default-deny and cannot weaken Community mTLS, checksum, fencing, quorum, repair, backup, or plan-first invariants, and the Community build contains no closed source, proprietary verifier, key, or network license dependency
  - `registers_profiles`: `["edition-membership"]`
  - `validation`: `["cpp-build","cpp-unit","Raft-fault","CLI-integration","item-loc-budget"]`
  - `evidence`: sha256:a5cf95f45313916729f9f1928ae482f5a4b5ab4e43311cbd97269afd854a99a8@Artifacts/evidence/HFS-C-0036/acceptance.yaml

- [x] `HFS-C-0037` Qualify rolling upgrade and rollback.
  - `kind`: implementation and validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["cpp20","rust"],"artifact_role":"product_and_validation_tool","ffi":"process_argv"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4750,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0036, HFS-C-0085]`
  - `owned_paths`: `compatibility/**`, `src/upgrade/**`, `src/cli/extensions/HFS-C-0037/**`, `src/control/extensions/HFS-C-0037/**`, `tests/upgrade/**`
  - `deliverable`: version-skew-safe Community rolling upgrade and rollback from every supported prior minor
  - `acceptance`: across two-to-four-node Community clusters, faults at each upgrade step retain format compatibility, the topology's documented quorum/availability state, snapshot and retained-generation readability, proof-gated GC safety, and rollback ability
  - `registers_profiles`: `["upgrade"]`
  - `validation`: `["cpp-build","fault","item-loc-budget"]`
  - `evidence`: sha256:b081a32fbe3a1e4dde24900b73fe15cac25ff3ddaf96567963af94eb6ecc5d12@Artifacts/evidence/HFS-C-0037/acceptance.yaml

- [x] `HFS-C-0038` Expose metrics and foreground-latency controls.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4550,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0018, HFS-C-0030, HFS-C-0082, HFS-C-0084]`
  - `owned_paths`: `include/harnessfs/metrics/**`, `src/metrics/**`, `src/control/status/**`, `src/repair/throttle/**`, `tests/cpp/metrics/**`
  - `deliverable`: workload, repair, reserve, amplification, and p99 observability with repair backoff
  - `acceptance`: one-screen status and public metrics distinguish decodable, writable, and self-healing states, expose capacity/reserve/repair ETA/amplification and workload p50/p95/p99, and demonstrably back repair off before the frozen foreground p99 admission threshold is exceeded
  - `registers_profiles`: `["metrics-integration"]`
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:fca9d2141dd768f5723d47f9bcd664d0e2ffad18b38273eae42b3e8f7ea7672f@Artifacts/evidence/HFS-C-0038/acceptance.yaml

- [x] `HFS-C-0039` Package a signed DEB and safe join workflow.
  - `kind`: packaging and implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["cpp20","rust"],"artifact_role":"packaging","ffi":"process_argv"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4000,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0028, HFS-C-0036, HFS-C-0037, HFS-C-0094, HFS-C-0095, HFS-C-0096]`
  - `owned_paths`: `packaging/**`, `src/cli/extensions/HFS-C-0039/**`, `src/control/extensions/HFS-C-0039/**`, `tests/package/**`
  - `deliverable`: reproducible signed Community package with PENDING-to-SERVING bootstrap, single-use join tokens, and the accepted public edition boundary
  - `acceptance`: on clean supported Ubuntu, install, upgrade, rollback, signature verification, two-through-four-node join, and abandoned-bootstrap cleanup pass; the package inventory contains only the `hfsd` executable and `hfs` CLI, with server, mount, and optional supervisor as modes/processes of that same `hfsd`, and rejects a shipped `hfs.ko` or any extra daemon, sidecar, web, mount, or supervisor product binary; storage node five, a fifth net member, and a role change that starts accepting shards return a stable plan-only `enterprise_required` result before mutation through both CLI and direct RPC, while clients and metadata-only witnesses do not count
  - `registers_profiles`: `["package"]`
  - `validation`: `["cpp-build","cpp-unit","Raft-fault","CLI-integration","upgrade","item-loc-budget"]`
  - `evidence`: sha256:414152684bf687944b53ebddfb1af6adcb6a7f04920b25cf5220b9f426ff6acd@Artifacts/evidence/HFS-C-0039/acceptance.yaml

- [x] `HFS-C-0040` Accept the Community production and simple-operation gate.
  - `kind`: milestone gate
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["cpp20","rust"],"artifact_role":"integration_test","ffi":"file_manifest"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":2350,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0030, HFS-C-0033, HFS-C-0036, HFS-C-0037, HFS-C-0038, HFS-C-0039, HFS-C-0084, HFS-C-0085, HFS-C-0087, HFS-C-0094, HFS-C-0095, HFS-C-0096]`
  - `owned_paths`: `tests/acceptance/m3/**`, `Artifacts/evidence/HFS-C-0040/**`
  - `deliverable`: integrated Community production, safety, recovery, and operator-experience evidence
  - `acceptance`: from a clean signed-package installation, a new operator follows only the public quickstart to complete `init -> join -> mount -> durable verified file` on a two-node cluster within ten measured minutes excluding download time and without editing configuration or deploying an external database/orchestrator; the same binaries expand through nodes three and four, reject node five before mutation, keep `hfs status` within a 120x30 terminal with one actionable next step, and pass snapshot, backup/empty-cluster restore, upgrade/rollback, scrub/repair, rebalance/GC, security fencing, repair-flow, and representative/adversarial Community fault loads under the configured p99 admission threshold
  - `registers_profiles`: `["community-production"]`
  - `validation`: `["cpp-build","cpp-unit","coldifier-fault","placement-property","Raft-fault","snapshot-fault","rebalance-GC-fault","disaster-recovery","edition-membership","extension-control-spi","extension-io-spi","extension-repair-spi","upgrade","metrics-integration","fault","package","item-loc-budget"]`
  - `evidence`: sha256:443fafd8fe263a2caec8a78508253fa5f703ba2428bef5c9a4c7c82811db7123@Artifacts/evidence/HFS-C-0040/acceptance.yaml

- [x] `HFS-C-0041` Freeze the benchmark protocol and runner kernel.
  - `kind`: validation infrastructure
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"benchmark_tool","ffi":"process_argv"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3900,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0038, HFS-C-0040]`
  - `owned_paths`: `benchmarks/protocol/**`, `benchmarks/runner/core/**`, `Artifacts/evidence/HFS-C-0041/**`
  - `deliverable`: immutable preregistration schema, fairness/equivalence contract, case identity, randomized-block plan, resource lease model, and resumable runner kernel
  - `acceptance`: Master freezes every field, required cell, repetition, omission rule, resource ceiling, durability equivalence, timestamp/digest order, Design §6 threshold, and competitive oracle in the Community benchmark contract before any scored result timestamp; deterministic runner fixtures prove stable case identity, ordering, resume, timeout, and fail-closed incomplete-cell behavior
  - `validation`: `["item-loc-budget"]`
  - `evidence`: sha256:706e29260726835eab2b34e79444126510e8467ca735a9cb0fcd54b8e8860162@Artifacts/evidence/HFS-C-0041/acceptance.yaml

- [x] `HFS-C-0042` Implement FUSE-over-io_uring behind capability checks.
  - `kind`: optimization
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["c11","cpp20"],"artifact_role":"product","ffi":"c_abi:liburing_libfuse_syscall"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4300,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0012, HFS-C-0090]`
  - `owned_paths`: `src/client/io_uring/**`, `src/client/fast_path_dispatch/HFS-C-0042.*`, `tests/cpp/client/io_uring/**`, `benchmarks/cases/HFS-C-0042/**`
  - `deliverable`: supported-kernel fast path with one unchanged semantic implementation
  - `acceptance`: unsupported stacks retain the verified `/dev/fuse` path and supported stacks pass correctness plus benchmark admission
  - `validation`: `["cpp-build","posix","fault","benchmark","item-loc-budget"]`
  - `evidence`: sha256:45a359501a17fb243600062aa5b817014befb946d5901de95bda8a53ee5710a3@Artifacts/evidence/HFS-C-0042/acceptance.yaml

## 6. M3 — Community Production Product

- [x] `HFS-C-0043` Implement immutable local-NVMe passthrough.
  - `kind`: optimization
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["c11","cpp20"],"artifact_role":"product","ffi":"c_abi:libfuse_syscall"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4200,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0012, HFS-C-0090]`
  - `owned_paths`: `src/client/passthrough/**`, `src/client/fast_path_dispatch/HFS-C-0043.*`, `tests/cpp/client/passthrough/**`, `benchmarks/cases/HFS-C-0043/**`
  - `deliverable`: read-only passthrough for complete immutable locally materialized generations
  - `acceptance`: an eligible immutable generation uses the faster path and remains byte-identical; recall, generation change, and process failure revoke access before stale data can be served
  - `validation`: `["posix","fault","benchmark","item-loc-budget"]`
  - `evidence`: sha256:13f386d8f7ca184bea6265c2f937d635e3b5dbe33fcb138e6d626ac4aa0f88f8@Artifacts/evidence/HFS-C-0043/acceptance.yaml

- [x] `HFS-C-0044` Implement adaptive hedged reads.
  - `kind`: optimization
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4100,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0025, HFS-C-0090]`
  - `owned_paths`: `src/client/hedged_read/**`, `src/client/fast_path_dispatch/HFS-C-0044.*`, `tests/cpp/client/hedged_read/**`, `benchmarks/cases/HFS-C-0044/**`
  - `deliverable`: bounded duplicate reads selecting the fastest verified HOT replica or valid COLD shard set
  - `acceptance`: the policy improves tail latency without returning unverified data or exceeding its amplification budget
  - `validation`: `["cpp-unit","fault","benchmark","item-loc-budget"]`
  - `evidence`: sha256:14fc871ed7cefc3eaea8c98c710980bde694777ca077548c2cc9d7760edab05f@Artifacts/evidence/HFS-C-0044/acceptance.yaml

- [x] `HFS-C-0045` Measure and hand off future Enterprise fast-path candidates.
  - `kind`: measured decision
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"decision_record","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1900,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0042, HFS-C-0043, HFS-C-0044, HFS-C-0090]`
  - `owned_paths`: `Docs/decisions/fast_paths/**`, `Artifacts/evidence/HFS-C-0045/**`
  - `deliverable`: public measurement dossier handing RDMA, SPDK, and kernel-front-end candidates to the Enterprise phase; no candidate is admitted to Community
  - `acceptance`: every candidate has a public profile showing whether TCP, NVMe, FUSE, CPU, or copying is the measured bottleneck, a quantified benefit ceiling, correctness/security risk, and maintenance cost; all three remain explicit Community deferrals and only their immutable evidence digests may be handed to Enterprise for a later private implement-or-defer decision, while this item authorizes no Community code, allocates no ID, and edits neither phase DAG
  - `validation`: `["benchmark","item-loc-budget"]`
  - `evidence`: sha256:a9a2d62ec3a808ddb80cb9ae37429a5885e14a8a39ce91c1ef8005fd1d437cb3@Artifacts/evidence/HFS-C-0045/acceptance.yaml

- [x] `HFS-C-0063` Model namespace and inode/dentry semantics.
  - `kind`: implementation and validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"independent_model","ffi":"file_fixture"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4100,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0008]`
  - `owned_paths`: `model/namespace/**`, `tests/model/namespace/**`, `tests/fixtures/model/namespace/**`
  - `deliverable`: deterministic namespace, inode/dentry generation, link, rename, open-pin, cookie, attribute, and quota reference model
  - `acceptance`: nonempty histories cover every declared namespace operation and deterministically expose the documented success, stale, conflict, and retry results
  - `validation`: `["rust-build","rust-unit","item-loc-budget"]`
  - `evidence`: sha256:772b1823987414fa763384400cdb75221fa57dda857fea9f18468f2c6534bad0@Artifacts/evidence/HFS-C-0063/acceptance.yaml

- [x] `HFS-C-0064` Model sessions, request deduplication, and fencing.
  - `kind`: implementation and validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"independent_model","ffi":"file_fixture"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3500,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0008]`
  - `owned_paths`: `model/session/**`, `tests/model/session/**`, `tests/fixtures/model/session/**`
  - `deliverable`: deterministic session, result-window, ACK-floor, term, capability, and write-epoch reference model
  - `acceptance`: retries, expiry, compaction, election, callback loss, and stale credentials yield stable nonambiguous results without double commit or authorization after fencing
  - `validation`: `["rust-build","rust-unit","item-loc-budget"]`
  - `evidence`: sha256:3df1f09ebfc2ae1ba32829417633a3634d7dbfc36c77f24b4f94a57c72618b0c@Artifacts/evidence/HFS-C-0064/acceptance.yaml

- [x] `HFS-C-0065` Model publication, retention, and aggregate replay.
  - `kind`: implementation and validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"independent_model","ffi":"file_fixture"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4100,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0008, HFS-C-0063, HFS-C-0064]`
  - `owned_paths`: `model/publication/**`, `model/replay/**`, `tests/model/publication/**`, `tests/model/replay/**`, `tests/fixtures/model/publication/**`
  - `deliverable`: atomic file-publication, snapshot/open-pin retention, cleanup, and full-history replay model
  - `acceptance`: arbitrary combined histories replay byte-identically, expose only whole committed generations, retain every pin, reject stale authority, and cover every model operation in the frozen inventory
  - `registers_profiles`: `["model-replay"]`
  - `validation`: `["rust-build","rust-unit","item-loc-budget"]`
  - `evidence`: sha256:db0668203e89a80aab47a30f6cfc763b0e1bc0f78c37d0da429aa80710ad36be@Artifacts/evidence/HFS-C-0065/acceptance.yaml

- [x] `HFS-C-0066` Authenticate RPC peers with TLS 1.3.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"reviewed_tls_library_api"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3700,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0010]`
  - `owned_paths`: `include/harnessfs/rpc/tls/**`, `src/rpc/tls/**`, `tests/cpp/rpc/tls/**`
  - `deliverable`: TLS 1.3 mutual peer authentication, cluster/EKU validation, short-lived certificate handling, and negotiated protocol binding
  - `acceptance`: valid peers connect; plaintext, TLS <=1.2, wrong cluster/EKU, absent/expired credentials, and old-CA credentials past the committed rotation boundary fail before service dispatch
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:5070157637fbc06bd56789e336b5164376697ee1e83e17de72c6802feb4ba1ab@Artifacts/evidence/HFS-C-0066/acceptance.yaml

- [x] `HFS-C-0067` Bound RPC transport, retry, and overload behavior.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4200,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0010, HFS-C-0066]`
  - `owned_paths`: `include/harnessfs/rpc/transport/**`, `src/rpc/transport/**`, `src/daemon/queues/**`, `tests/cpp/rpc/transport/**`
  - `deliverable`: persistent reconnecting transport with separate bounded control/data queues, deadlines, request retry, credits, and overload rejection
  - `acceptance`: reconnect, lost reply, deadline, retry, queue saturation, credit exhaustion, oversized length, and slow-peer tests preserve request identity, reject overload before allocation growth, and make bounded forward progress after pressure clears
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:52ecc6b827d01b665f29db89fb4aabcecf63dfcdf5ac01c02c7fd2cfdbd60fe0@Artifacts/evidence/HFS-C-0067/acceptance.yaml

- [x] `HFS-C-0068` Implement store WAL, index, checkpoint, and restart recovery.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4300,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0011]`
  - `owned_paths`: `include/harnessfs/store/index/**`, `include/harnessfs/store/recovery/**`, `src/store/index/**`, `src/store/recovery/**`, `tests/cpp/store/index/**`, `tests/cpp/store/recovery/**`
  - `deliverable`: write-ahead-logged segment index, durable checkpoint, bounded scan rebuild, and corruption-aware restart recovery
  - `acceptance`: clean and crash restarts rebuild or restore the same index from sealed headers/footers, expose only valid records, bound scan memory, reject corrupt checkpoints, and preserve a positive healthy read/write path
  - `registers_profiles`: `["storage-restart"]`
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:47d116ce200e5c758ee0ca585b8936dae153c4d76895f26f3b7a57747a920b1a@Artifacts/evidence/HFS-C-0068/acceptance.yaml

- [x] `HFS-C-0069` Implement FUSE namespace object operations.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4150,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0012, HFS-C-0063]`
  - `owned_paths`: `include/harnessfs/client/namespace_ops/**`, `src/client/namespace_ops/**`, `tests/cpp/client/namespace_ops/**`
  - `deliverable`: directory, symlink, hard-link, lookup, readdir, and stable namespace-handle client operations
  - `acceptance`: nonempty positive and stale-generation cases agree with the namespace model for create, lookup, link, unlink, rename, symlink, readdir, and handle reuse
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:751d2085377d934835f8e582d6e83ba87848ca0ec63e30dce2978e84f7f6c27d@Artifacts/evidence/HFS-C-0069/acceptance.yaml

- [x] `HFS-C-0070` Implement client modes, IDs, xattrs, and ACLs.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4000,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0069]`
  - `owned_paths`: `include/harnessfs/client/security/**`, `src/client/security/**`, `tests/cpp/client/security/**`
  - `deliverable`: POSIX mode/uid/gid, `user.*` xattr, and Linux ACL client operations with authenticated numeric identity mapping
  - `acceptance`: valid owners and permissions round-trip; denied, malformed, oversized, stale-identity, unsupported namespace, and ACL inheritance cases return the documented results without privilege widening
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:fa9d7299606b77da7c49edd308246b6725fa7452f97d142d36ebe9ee31c996f8@Artifacts/evidence/HFS-C-0070/acceptance.yaml

- [x] `HFS-C-0071` Implement client locks, callback invalidation, and fail-stop supervision.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["c11","cpp20"],"artifact_role":"product","ffi":"c_abi:libfuse_syscall"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4350,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0012, HFS-C-0069, HFS-C-0070]`
  - `owned_paths`: `include/harnessfs/client/locking/**`, `include/harnessfs/client/supervisor/**`, `src/client/locking/**`, `src/client/supervisor/**`, `tests/cpp/client/locking/**`, `tests/cpp/client/supervisor/**`
  - `deliverable`: session-scoped byte-range locks, cache callback invalidation, stuck-connection abort, remount, and documented fail-stop `EIO`
  - `acceptance`: lock conflict/reclaim, callback loss, stale cache, hung request, client death, abort, and remount cases preserve fencing and never serve unsafe cache state; healthy mount and remount smoke paths complete
  - `registers_profiles`: `["mount-smoke"]`
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:e33a6fff84ac08ef36741a3ee18ab5c4964b7b9e166e10edcefbcdb3dbb32a92@Artifacts/evidence/HFS-C-0071/acceptance.yaml

- [x] `HFS-C-0072` Implement file-size and allocation mutation semantics.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4000,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0013, HFS-C-0071]`
  - `owned_paths`: `include/harnessfs/file/mutation/**`, `src/file/mutation/**`, `tests/cpp/publication/mutation/**`
  - `deliverable`: generation-preserving append, truncate, sparse-write, hole-punch, preallocation, and synchronized-open mutation paths
  - `acceptance`: positive, boundary, retry, and crash histories for `O_TRUNC`, truncate, append, sparse write, hole punch, and every supported `fallocate` mode obey Design §11, never expose an intermediate size/allocation map, and agree with the publication model
  - `validation`: `["cpp-build","cpp-unit","model-replay","item-loc-budget"]`
  - `evidence`: sha256:c5213832653a11f32a3e925665d1bc534030940bcaf845a5751a6cf463b343ee@Artifacts/evidence/HFS-C-0072/acceptance.yaml

- [x] `HFS-C-0073` Integrate file-publication durability boundaries.
  - `kind`: implementation and validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product_and_test","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4100,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0013, HFS-C-0014, HFS-C-0072]`
  - `owned_paths`: `include/harnessfs/file/durability/**`, `src/file/durability/**`, `tests/cpp/publication/durability/**`, `tests/model/publication/integration/**`
  - `deliverable`: receipt-to-root durability integration and executable publication-model conformance runner
  - `acceptance`: `fsync`, `fdatasync`, `O_SYNC`, `O_DSYNC`, and close each expose exactly the documented data, metadata, receipt, and manifest-root boundary across success, lost reply, crash, and restart; the bootstrap conformance runner rejects mixed or prematurely durable generations
  - `registers_profiles`: `["publication-model"]`
  - `validation`: `["cpp-build","cpp-unit","model-replay","item-loc-budget"]`
  - `evidence`: sha256:e0cd8e855ecc4aeaa69a83196b84b46bc26385d5ab0dfc102191def2147f2187@Artifacts/evidence/HFS-C-0073/acceptance.yaml

- [x] `HFS-C-0074` Implement namespace topology mutations and open pins.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4350,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0016, HFS-C-0063]`
  - `owned_paths`: `include/harnessfs/namespace/topology/**`, `src/namespace/topology/**`, `tests/cpp/namespace/topology/**`
  - `deliverable`: atomic rename/`renameat2`, link, unlink, and open-after-unlink retention over sequence-indexed namespace versions
  - `acceptance`: positive, conflicting, lost-reply, election, `NOREPLACE`, `EXCHANGE`, hard-link, unlink, and open-pin histories match the namespace model without cycles, lost names, resurrected dentries, or premature inode reclamation
  - `validation`: `["cpp-build","cpp-unit","model-replay","item-loc-budget"]`
  - `evidence`: sha256:d5e0fb51386c80d3e1faa8a6a2fac6a5ad535d340d2a17f13a54577e8db11344@Artifacts/evidence/HFS-C-0074/acceptance.yaml

- [x] `HFS-C-0075` Implement namespace handles, directory cookies, and directory durability.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4300,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0016, HFS-C-0074, HFS-C-0064]`
  - `owned_paths`: `include/harnessfs/namespace/handles/**`, `include/harnessfs/namespace/directory/**`, `src/namespace/handles/**`, `src/namespace/directory/**`, `tests/cpp/namespace/handles/**`, `tests/cpp/namespace/directory/**`
  - `deliverable`: generation-safe file handles, stable directory cookies, paginated readdir snapshots, and directory-fsync sequence receipts
  - `acceptance`: stale handles and cookies fail explicitly, valid pagination neither skips nor duplicates entries within its frozen sequence, retries remain idempotent, and directory `fsync` makes exactly its acknowledged namespace sequence recoverable after crash
  - `validation`: `["cpp-build","cpp-unit","model-replay","item-loc-budget"]`
  - `evidence`: sha256:0ad8165cafba0df275ab38e0d88cbde80e31fe1e09dd43f6615e69c59213f3ab@Artifacts/evidence/HFS-C-0075/acceptance.yaml

- [x] `HFS-C-0076` Implement namespace attributes, quota accounting, and model conformance.
  - `kind`: implementation and validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product_and_test","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4300,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0016, HFS-C-0070, HFS-C-0074, HFS-C-0075, HFS-C-0065]`
  - `owned_paths`: `include/harnessfs/namespace/attributes/**`, `include/harnessfs/namespace/quota/**`, `src/namespace/attributes/**`, `src/namespace/quota/**`, `tests/cpp/namespace/attributes/**`, `tests/cpp/namespace/quota/**`, `tests/model/namespace/conformance/**`
  - `deliverable`: sequence-consistent mode/uid/gid/xattr/ACL attributes, logical/raw quota accounting, and full namespace-model conformance histories
  - `acceptance`: attribute and quota updates are atomic with their namespace sequence; valid charge/release paths make progress, over-limit mutations fail before publication, retries never double-charge, and the frozen operation inventory agrees with the aggregate model including stale, crash, and election cases
  - `validation`: `["cpp-build","cpp-unit","model-replay","item-loc-budget"]`
  - `evidence`: sha256:5c64800fe50aacd3653979d3e10603febcbaf544a7281c1c1b3d8db86a565d0f@Artifacts/evidence/HFS-C-0076/acceptance.yaml

- [x] `HFS-C-0077` Implement Community witness, three-voter membership, and checkpoints.
  - `kind`: implementation and validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product_and_test","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4400,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0022]`
  - `owned_paths`: `include/harnessfs/raft/membership/**`, `include/harnessfs/raft/checkpoint/**`, `src/raft/membership/**`, `src/raft/checkpoint/**`, `tests/cpp/raft/membership/**`, `tests/cpp/raft/checkpoint/**`, `tests/fault/raft/**`
  - `deliverable`: independent external-witness and ordinary three-voter modes with reviewed membership changes, snapshots, checkpoint installation, and Raft-tail recovery
  - `acceptance`: two storage voters plus an independent witness and ordinary three-voter clusters make healthy progress, survive the frozen voter-fault matrix, reject overlapping or unsafe membership changes, and restore checkpoint plus Raft tail without losing a committed entry; every advertised service-HA voter set proves independent host, power, and persistent-storage domains
  - `registers_profiles`: `["Raft-fault"]`
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:20cd6c4686d6e57eef939e4b2cbc1b3e02a4b793adb96ff7426c9ce7d70f944e@Artifacts/evidence/HFS-C-0077/acceptance.yaml

## 7. M4 — Publicly Measured Community Fast Path

Community benchmark contract:

- Before the first measured run, `HFS-C-0041` commits a preregistration manifest
  containing case IDs, dataset/content digests, exact commands, topology,
  resource budgets, durability semantics, cache-reset procedure, fault schedule,
  warm-up, randomized run order and seed, repetitions, timeout, exclusion and
  outlier rules, metrics, statistical estimator, confidence interval, and every
  pass/fail threshold. Results cannot amend that manifest.
- Required systems are HarnessFS Community, local NVMe, NFSv4.2, BeeGFS, and
  CephFS.
  The four distributed systems receive the same storage/client hosts, devices,
  network, CPU and memory ceilings, fill level, dataset, client concurrency, and
  correctness-equivalent durable operation. Local NVMe is a labeled single-host
  hardware ceiling and is never counted as a distributed competitive win.
- Required cells cover two, three, and four storage nodes where applicable;
  cold and warm cache; healthy state, one allowed storage failure, active
  repair, and active scrub; Git clone/fetch/status/checkout plus a real
  checkout/build loop; archive extract, tree walk, and artifact publication;
  sequential and 4 KiB random dataset reads and writes; and preregistered
  metadata microbenchmarks. Across the fault matrix at least five distinct
  storage identities and every identity in each advertised service-HA topology
  are exercised, and every selected failure identity is repeated at least five
  times. Every output is content-verified before its timing is admitted.
- Competitors use documented production-capable configurations reviewed before
  the run. NFSv4.2 must prove stable-write semantics; BeeGFS and CephFS must prove
  the configured replication/EC and metadata durability. A non-equivalent run
  is diagnostic only: it is labeled separately and excluded from rankings,
  composites, confidence-bound wins, and release admission.
- Each real/macro-workload cell has at least ten independently reset paired
  repetitions, and each microbenchmark cell at least seven, within
  preregistered randomized blocks.
  The public analysis reports every repetition and a paired 95% bootstrap
  confidence interval. Failed, timed-out, excluded, or outlier runs remain in
  raw evidence with the preregistered rule and reason; post-result cherry-pick,
  cache redefinition, silent retuning, or workload substitution is a hard fail.
- All applicable Design §6 latency/throughput gates remain release-blocking.
  Sequential reads reach at least 85% and aligned full-extent writes at least
  75% of the lower of usable media and link bandwidth; warm metadata reaches at
  least 200k operations/s per mount before leader CPU saturation. A healthy
  four-node Community `2+2 fsync` must meet `p50 <= 3 ms` and `p99 <= 15 ms` on
  the frozen §6 environment. The distinct Enterprise `4+2 fsync` target applies
  only at `N >= 6` and cannot be passed or claimed by a Community geometry.
- A fully disclosed release-admission composite uses the geometric mean of
  `competitor elapsed / HarnessFS elapsed` over the real workloads and never
  replaces their individual or tail results. Its paired 95% bootstrap
  confidence lower
  bound is at least `1.10` against NFSv4.2 and `1.00` against both BeeGFS and
  CephFS; for each distributed competitor at least one real workload reaches a
  lower bound of `1.15`, and no real workload falls below `0.80` of the fastest
  correctness-equivalent distributed competitor. The composite is an explicit
  admission oracle, not an unqualified marketing claim.
- Every competitive statement is scoped to one preregistered workload,
  environment, metric, and competitor. A superiority statement is admissible
  only when the complete paired 95% confidence interval lies beyond a 5%
  practical advantage in the favorable direction. The preregistration freezes
  metric direction and a practical-equivalence band: an interval wholly inside
  that band is a `tie`, while one that intersects a band boundary without
  clearing the superiority threshold is `inconclusive`. Ties, inconclusive
  results, regressions, timeouts, and
  failed runs are published; no synthetic score or average may hide tail
  latency or become an unqualified product claim.
- Public evidence includes hardware/firmware, kernel, filesystem and package
  versions, complete configurations, commands, environment, raw samples,
  stdout/stderr, result digests, CPU/memory, network and storage counters,
  p50/p95/p99, throughput, amplification, repair progress, analysis code, and
  a content-addressed retrieval manifest.

- [x] `HFS-C-0078` Implement scoped capability tokens and authorization.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3900,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0024]`
  - `owned_paths`: `include/harnessfs/capability/token/**`, `include/harnessfs/capability/authorization/**`, `src/capability/token/**`, `src/capability/authorization/**`, `tests/cpp/capability/token/**`, `tests/cpp/capability/authorization/**`
  - `deliverable`: signed term/session/object/operation-scoped capability tokens with bounded lifetime and default-deny authorization
  - `acceptance`: nonempty allow cases authorize only their frozen identity, object, operation, term, session, and lifetime; alteration, widening, replay outside scope, expiry, unknown issuer, and malformed encoding fail without mutation or information-bearing fallback
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:eb5f545b3c69faf24fd93f011f27e740deb57f99f8ca7c6abf47238099b1f94b@Artifacts/evidence/HFS-C-0078/acceptance.yaml

- [x] `HFS-C-0079` Enforce write epochs, callback loss, and minority fencing.
  - `kind`: implementation and validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product_and_test","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4200,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0023, HFS-C-0078]`
  - `owned_paths`: `include/harnessfs/capability/fencing/**`, `src/capability/fencing/**`, `tests/cpp/capability/fencing/**`, `tests/fault/fencing/**`
  - `deliverable`: exclusive Raft-committed write epochs and fail-closed fencing for stale terms, sessions, callbacks, credentials, and minority partitions
  - `acceptance`: a valid epoch makes positive write, repair, deletion, and publication progress; stale term/session/epoch credentials, lost callbacks, expired capability tokens, and minority partitions authorize no cached read requiring recall and no mutation, including after reconnect or delayed message delivery
  - `registers_profiles`: `["fencing-fault"]`
  - `validation`: `["cpp-build","cpp-unit","Raft-fault","session-model","item-loc-budget"]`
  - `evidence`: sha256:8a521ec80dd872814fe7cd0bec9454a97bcda8211ccc52d5f99ae50429a52e8f@Artifacts/evidence/HFS-C-0079/acceptance.yaml

- [x] `HFS-C-0080` Enforce fully protected Community COLD layouts.
  - `kind`: implementation and validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product_and_test","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4300,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0006, HFS-C-0025]`
  - `owned_paths`: `include/harnessfs/distributed/cold/**`, `src/distributed/cold/**`, `tests/cpp/distributed/cold/**`, `tests/fault/distributed_layout/**`
  - `deliverable`: fixed Community `2+1`, `3+1`, and `2+2` records with exact geometry, distinct-node placement, receipt, readability, and writability contracts
  - `acceptance`: every applicable COLD geometry has a nonempty successful publish/read case after all required durable receipts and exhausts its declared loss matrix; unavailable geometries fail explicitly, and no under-policy or stale-epoch shard set can publish, reconstruct unverified bytes, or silently lower parity
  - `registers_profiles`: `["distributed-layout"]`
  - `validation`: `["cpp-build","cpp-unit","codec-property","placement-property","fencing-fault","item-loc-budget"]`
  - `evidence`: sha256:e71366136ef9a58a8778931ade2b274347408b75d23465282451135e8c707057@Artifacts/evidence/HFS-C-0080/acceptance.yaml

- [x] `HFS-C-0081` Implement bounded reconstruction and restart-safe repair progress.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4300,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0027, HFS-C-0080]`
  - `owned_paths`: `include/harnessfs/repair/reconstruction/**`, `include/harnessfs/repair/scheduler/**`, `src/repair/reconstruction/**`, `src/repair/scheduler/**`, `tests/cpp/repair/reconstruction/**`, `tests/cpp/repair/scheduler/**`
  - `deliverable`: checksum-verified reconstruction with explicit byte/IO/concurrency limits, durable progress, and idempotent daemon/leader restart
  - `acceptance`: every repairable HOT/COLD loss case reconstructs the original BLAKE3 root, respects frozen rate and reserve ceilings, advances under available resources, and resumes without duplicated or skipped work after interruption; unrepairable cases stop safely with exact cause
  - `validation`: `["cpp-build","cpp-unit","codec-property","repair-flow-property","item-loc-budget"]`
  - `evidence`: sha256:492f9fe43a4a1e1c88ba00f10481b792ba452f7f38e110eb569a68e49714bc60@Artifacts/evidence/HFS-C-0081/acceptance.yaml

- [x] `HFS-C-0082` Implement identity-safe replacement and policy restoration.
  - `kind`: implementation and validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product_and_test","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4100,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0081, HFS-C-0015]`
  - `owned_paths`: `include/harnessfs/repair/replacement/**`, `src/repair/replacement/**`, `src/cli/extensions/HFS-C-0082/**`, `src/control/extensions/HFS-C-0082/**`, `tests/cpp/repair/replacement/**`, `tests/fault/distributed_repair/**`
  - `deliverable`: identity-safe target replacement, distinct eligible placement, atomic locator advance, and complete Community repair-conformance runner
  - `acceptance`: a positive replacement plan binds old and new identities, reconstructs only onto eligible distinct targets, verifies before atomic locator advance, restores exact policy when topology permits, and resumes idempotently after daemon or leader restart; stale, replayed, mismatched, or under-resourced plans fail before mutation
  - `registers_profiles`: `["distributed-repair"]`
  - `validation`: `["cpp-build","cpp-unit","locator-replay","fencing-fault","item-loc-budget"]`
  - `evidence`: sha256:9812134bdbaf245a9191040fb3852768d8aa7b6b66662f57631c3053b8d163a8@Artifacts/evidence/HFS-C-0082/acceptance.yaml

- [x] `HFS-C-0083` Expose physical and conservative logical `statfs` headroom.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3900,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0031, HFS-C-0076]`
  - `owned_paths`: `include/harnessfs/client/statfs/**`, `src/client/statfs/**`, `tests/cpp/client/statfs/**`
  - `deliverable`: mount-visible physical raw, conservative logical, quota-limited, watermark-limited, and repair-reserved capacity reporting
  - `acceptance`: positive and near-full heterogeneous cases return internally consistent raw/logical totals and free space, never overstate writable headroom, distinguish quota from physical exhaustion, change in the correct direction after allocation, release, topology, and quota events, and converge to the independently recomputed value
  - `validation`: `["cpp-build","cpp-unit","placement-property","model-replay","item-loc-budget"]`
  - `evidence`: sha256:2317aa26b7659f872c73763a6f9c0aac3819cdda3bbb5a814910dcb509ec1fc9@Artifacts/evidence/HFS-C-0083/acceptance.yaml

- [x] `HFS-C-0084` Enforce write admission, watermarks, quotas, and repair reserve.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4300,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0031, HFS-C-0083, HFS-C-0076, HFS-C-0081]`
  - `owned_paths`: `include/harnessfs/quota/admission/**`, `include/harnessfs/quota/reserve/**`, `src/quota/admission/**`, `src/quota/reserve/**`, `src/namespace/quota_integration/HFS-C-0084.*`, `tests/cpp/quota/admission/**`, `tests/cpp/quota/reserve/**`
  - `deliverable`: pre-staging logical/raw quota admission, capacity watermarks, and a non-user-consumable urgent-repair reserve
  - `acceptance`: admitted writes make positive progress and charge exactly once; ENOSPC or quota failure occurs before staging when exact headroom is insufficient, every watermark fills and drains deterministically, retries release or retain the documented charge, and foreground writes never consume the frozen repair reserve
  - `validation`: `["cpp-build","cpp-unit","placement-property","model-replay","item-loc-budget"]`
  - `evidence`: sha256:37a3dd288be5230c32ef1e9561774cdcf9826d1103d05cab1cccdcca959823a8@Artifacts/evidence/HFS-C-0084/acceptance.yaml

- [x] `HFS-C-0085` Implement proof-gated GC intents and deletion.
  - `kind`: implementation and validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product_and_test","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4400,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0034, HFS-C-0033, HFS-C-0076]`
  - `owned_paths`: `include/harnessfs/gc/proof/**`, `src/gc/proof/**`, `tests/cpp/gc/proof/**`, `tests/fault/rebalance_gc/**`
  - `deliverable`: durable GC intent, complete reachability/pin/grace proof, quorum authorization, deletion receipt, and rebalance/GC fault runner
  - `acceptance`: a positive unreachable-generation case passes every frozen proof and grace condition and is reclaimed; snapshots, open pins, directory versions, manifests, locators, retries, stale proofs, crashes, and membership changes cannot delete reachable data, while interrupted intents converge without double deletion
  - `registers_profiles`: `["rebalance-GC-fault"]`
  - `validation`: `["cpp-build","cpp-unit","locator-replay","snapshot-fault","model-replay","item-loc-budget"]`
  - `evidence`: sha256:93459834d243f19875a8cce87647d5577c24a14bf75967a5f392a07f3b115bf3@Artifacts/evidence/HFS-C-0085/acceptance.yaml

- [x] `HFS-C-0086` Implement signed incremental backup chains and sink verification.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4200,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0035]`
  - `owned_paths`: `include/harnessfs/backup/chain/**`, `include/harnessfs/backup/sink/**`, `src/backup/chain/**`, `src/backup/sink/**`, `tests/cpp/backup/chain/**`, `tests/cpp/backup/sink/**`
  - `deliverable`: signed full/incremental chain manifests, off-cluster sink protocol, resumable upload, and independent inventory/root verification
  - `acceptance`: a full plus nonempty incremental sequence reproduces each selected root, validates ordering, parent digest, signature, object digest, completeness, and deduplication at the sink, resumes idempotently after lost replies, and rejects gaps, forks, substitutions, rollback, corruption, and untrusted signers
  - `validation`: `["cpp-build","cpp-unit","item-loc-budget"]`
  - `evidence`: sha256:2918860eff68bc3f441004a2427e56beda087c2c14312902ef4d71f3da4315c2@Artifacts/evidence/HFS-C-0086/acceptance.yaml

## 8. Release Acceptance Gates

These nodes operationalize the normative requirements in
[Design §12](HarnessFS_Design_Specification.md#12-release-gates). The design
text owns what must be proven; these checklist nodes alone own its execution
state and evidence.

- [x] `HFS-C-0087` Restore and fence an empty replacement cluster.
  - `kind`: implementation and validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["cpp20","rust"],"artifact_role":"product_and_validation_tool","ffi":"process_argv"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4600,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0035, HFS-C-0086, HFS-C-0033, HFS-C-0085]`
  - `owned_paths`: `include/harnessfs/restore/**`, `src/restore/**`, `src/cli/extensions/HFS-C-0087/**`, `src/control/extensions/HFS-C-0087/**`, `tests/disaster_recovery/restore/**`, `tools/disaster_recovery/**`
  - `deliverable`: signed-chain selection, empty-cluster bootstrap, complete root reconciliation, force-new-cluster key/epoch rotation, old-cluster fencing, and disaster-recovery runner
  - `acceptance`: without Enterprise code, newest valid full/incremental chains created on every Community topology restore into an empty replacement cluster; every namespace/content root, identity, feature, and policy verifies before serving, incomplete or corrupt chains fail closed, force-new-cluster rotates epoch and keys and fences the old cluster, stale old-epoch credentials and delayed requests cannot mutate either cluster, retries remain idempotent, and the measured schedule proves the Design's 24-hour RPO target with published RPO/RTO
  - `registers_profiles`: `["disaster-recovery"]`
  - `validation`: `["cpp-build","cpp-unit","snapshot-fault","rebalance-GC-fault","fencing-fault","item-loc-budget"]`
  - `evidence`: sha256:0cdc4849dabb2596951eff44b81523cf6256a6e64c4118c226789948b4ee4fea@Artifacts/evidence/HFS-C-0087/acceptance.yaml

- [x] `HFS-C-0088` Implement benchmark system adapters and environment controls.
  - `kind`: validation infrastructure
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["cpp20","rust"],"artifact_role":"benchmark_tool","ffi":"process_argv"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4500,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0041, HFS-C-0040]`
  - `owned_paths`: `benchmarks/adapters/**`, `benchmarks/environment/**`, `benchmarks/runner/adapters/**`, `tests/benchmark/adapters/**`
  - `deliverable`: public HarnessFS, local-NVMe, NFSv4.2, BeeGFS, and CephFS adapters plus pinned hardware/software inventory, resource enforcement, durability proof, and cache-reset controls
  - `acceptance`: each system completes a nonempty correctness-equivalent durable fixture with exact commands/configuration and enforced host/device/network/CPU/memory ceilings; stable-write, replication/EC, and metadata-durability assertions are positively verified, while non-equivalent configuration, failed cache reset, hidden retune, or resource drift is labeled diagnostic and cannot enter a scored cell
  - `validation`: `["cpp-build","cpp-unit","community-production","item-loc-budget"]`
  - `evidence`: sha256:b716f9b0e6028f9f5eafae295bb0435d88a73b737726ffb49986e5a0dd477f3b@Artifacts/evidence/HFS-C-0088/acceptance.yaml

- [x] `HFS-C-0089` Implement benchmark workloads, cache control, and fault scheduling.
  - `kind`: validation infrastructure
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"benchmark_tool","ffi":"process_argv"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4600,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0041, HFS-C-0088]`
  - `owned_paths`: `benchmarks/workloads/**`, `benchmarks/scheduler/**`, `benchmarks/cache/**`, `tests/benchmark/workloads/**`, `tests/benchmark/scheduler/**`
  - `deliverable`: content-verifying real/macro/micro workload inventory, cold/warm cache controller, identity-complete failure/repair/scrub scheduler, randomized repetitions, and durable raw-sample ledger
  - `acceptance`: deterministic fixtures enumerate every preregistered topology/system/cache/fault/workload/repetition cell, exercise the required storage identities, verify every output before admitting its timing, retain timeout/failure/exclusion records, enforce reset/randomization/repair progress, and resume without losing or duplicating a case
  - `validation`: `["fault","community-production","item-loc-budget"]`
  - `evidence`: sha256:36bbedef949208bd90b130040d16298f53b0fe769f81e5efd57ff626ea17188e@Artifacts/evidence/HFS-C-0089/acceptance.yaml

- [x] `HFS-C-0094` Freeze bounded control-queue and placement extension hooks.
  - `kind`: specification and implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["c11","cpp20"],"artifact_role":"public product-extension ABI and C++20 dispatcher","ffi":"versioned_c_abi"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3900,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0006, HFS-C-0036, HFS-C-0038]`
  - `owned_paths`: `include/harnessfs/extensions/control/**`, `src/extensions/control/HFS-C-0094/**`, `src/control/extensions/HFS-C-0094/**`, `src/placement/extensions/HFS-C-0094/**`, `tests/cpp/extensions/control/HFS-C-0094/**`
  - `deliverable`: stable, item-local registration and bounded C ABI hooks for control-queue scheduling and placement lookup with the Community C++20 implementation as the mandatory fallback
  - `acceptance`: absent, malformed, incompatible, slow, failed, or over-budget extensions deterministically use or return to the Community implementation without changing ordering, placement, fencing, credit, cancellation, memory, or overload semantics; a valid in-process extension registers without a new executable or process and the public ABI passes mixed-version, ownership, unwind, and concurrency tests
  - `registers_profiles`: `["extension-control-spi"]`
  - `validation`: `["cpp-build","cpp-unit","placement-property","metrics-integration","item-loc-budget"]`
  - `evidence`: sha256:2f64cd63ea0570c083463a4ac7319a032fe14492c2cfd6d3e6193d4fee38e8a5@Artifacts/evidence/HFS-C-0094/acceptance.yaml

- [x] `HFS-C-0095` Freeze bounded data-I/O, verified-read, and EC extension hooks.
  - `kind`: specification and implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["c11","cpp20"],"artifact_role":"public product-extension ABI and C++20 dispatcher","ffi":"versioned_c_abi"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4300,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0003, HFS-C-0011, HFS-C-0012, HFS-C-0036]`
  - `owned_paths`: `include/harnessfs/extensions/io/**`, `src/extensions/io/HFS-C-0095/**`, `src/client/data_extensions/HFS-C-0095/**`, `src/storage/io_extensions/HFS-C-0095/**`, `src/codec/extensions/HFS-C-0095/**`, `tests/cpp/extensions/io/HFS-C-0095/**`
  - `deliverable`: stable, bounded submission, buffer, verified-read, and EC-operation hook ABI with one C++20 semantic dispatcher and mandatory Community fallback
  - `acceptance`: every hook preserves length, checksum, receipt, timeout, retry, cancellation, allocation, and amplification bounds; invalid or unavailable extensions fall back before publication or byte exposure, mixed-version and panic/unwind fixtures fail closed, and no extension can bypass the single Community durability and verification path or add a product process
  - `registers_profiles`: `["extension-io-spi"]`
  - `validation`: `["cpp-build","cpp-unit","codec-property","storage-restart","distributed-layout","item-loc-budget"]`
  - `evidence`: sha256:f36839683cec579c743359c95f0a7c1b4260bc29b1963b841993fc996f5f42a7@Artifacts/evidence/HFS-C-0095/acceptance.yaml

- [x] `HFS-C-0096` Freeze bounded repair-scheduler and p99-feedback extension hooks.
  - `kind`: specification and implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["c11","cpp20"],"artifact_role":"public product-extension ABI and C++20 dispatcher","ffi":"versioned_c_abi"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3700,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0036, HFS-C-0038, HFS-C-0081, HFS-C-0084]`
  - `owned_paths`: `include/harnessfs/extensions/repair/**`, `src/extensions/repair/HFS-C-0096/**`, `src/repair/scheduler_extensions/HFS-C-0096/**`, `tests/cpp/extensions/repair/HFS-C-0096/**`
  - `deliverable`: stable repair-priority, resource-lease, progress, and foreground-p99 feedback hooks with a mandatory safe Community scheduler fallback
  - `acceptance`: extensions cannot consume publication reserve, forge progress, skip verification, starve an eligible repair, exceed resource/p99 limits, or weaken restart idempotence; missing, failed, stale, and adversarial implementations fall back safely, and ABI lifetime, cancellation, concurrent callback, and mixed-version tests pass without another process
  - `registers_profiles`: `["extension-repair-spi"]`
  - `validation`: `["cpp-build","cpp-unit","distributed-repair","metrics-integration","item-loc-budget"]`
  - `evidence`: sha256:b3bced73cc27b0c3537da28aec521cc5552ba672d09b45909499a270e9da4646@Artifacts/evidence/HFS-C-0096/acceptance.yaml

- [x] `HFS-C-0097` Freeze the independent plan-only placement reference profile.
  - `kind`: validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"Independent Rust validation/profile producer; never linked into or shipped with the product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4200,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0001, HFS-C-0099]`
  - `owned_paths`: `tools/placement_reference/HFS-C-0097/**`, `tests/fixtures/placement_reference/HFS-C-0097/**`
  - `deliverable`: deterministic Rust reference validator and registered profile that consumes the frozen Python planner only as read-only differential input and emits canonical calculation/support labels
  - `acceptance`: exhaustive and adversarial two-through-four-node cases preserve Community runtime-certifiable geometry, while every `N >= 5` case deterministically emits `calculation_only=true` and `runtime_validated=false`; no output authorizes membership, device formatting, placement, repair, service, HA, or runtime support, malformed or ambiguous Python differential output fails closed, and the frozen Python blobs remain byte-identical
  - `registers_profiles`: `["planner-reference"]`
  - `validation`: `["rust-build","rust-unit","planner-unit","planner-smoke","planner-clean","item-loc-budget"]`
  - `evidence`: sha256:caf1944f7942bab542bef976ab4921d037689ea23a100001d091352f6398193e@Artifacts/evidence/HFS-C-0097/acceptance.yaml

- [x] `HFS-C-0098` Repair and certify cross-profile build-manifest isolation.
  - `kind`: build-contract repair and validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"cpp20","allowed":["cpp20"],"artifact_role":"CMake build-manifest repair plus item-local cross-profile regression tests; no new product process","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4200,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0001, HFS-C-0002, HFS-C-0003]`
  - `owned_paths`: `tests/cpp/format/hfs-module.cmake`, `tests/cpp/format/HFS-C-0098/**`, `src/codec/hfs-module.cmake`, `tests/cpp/codec/HFS-C-0098/**`
  - `deliverable`: profile-safe format and codec module registration plus independent regression contracts that never reference absent C++ targets when C++ is disabled
  - `acceptance`: fresh `cpp-build`, `cpp-unit`, `rust-build`, and `rust-unit` runs all pass; with `HFS_ENABLE_CPP=OFF` the format and codec manifests create or mutate no C++ target and never call a target command on `hfs_format` or `hfs_codec`, while C++-enabled builds retain both complete contracts and regression fixtures fail if either profile boundary is weakened
  - `validation`: `["cpp-build","cpp-unit","rust-build","rust-unit","item-loc-budget"]`
  - `evidence`: sha256:8d44632ea282577badce8b57a11407b526006ace7514bb81a3219513d8d705f0@Artifacts/evidence/HFS-C-0098/acceptance.yaml

- [x] `HFS-C-0099` Fence accepted controller state before downstream admission.
  - `kind`: validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"python","allowed":["python"],"artifact_role":"Execution-controller, authority, and regression code only; never linked into or shipped with the HarnessFS product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":2400,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0101]`
  - `owned_paths`: `tools/harnessfs_execution_controller.py`, `tools/harnessfs_execution_authority.py`, `tests/test_harnessfs_execution_controller.py`
  - `deliverable`: crash-recoverable post-acceptance persistence barrier that closes claim, integration, and generation-gate state on disk before any later authority validation, integration selection, or worker admission
  - `acceptance`: the exact append-only generation-4 WAL bytes remain immutable and the validation worker changes no canonical source; an isolated regression proves every positive `process_integrations` result persists the fully closed state exactly once while a zero result performs no redundant write, the full canonical controller suite and `validate-authority` pass, and a same-tick accepted-generation-gate fixture can materialize its next dependency only after disk authority observes the accepted gate
  - `validation`: `["item-loc-budget"]`
  - `evidence`: sha256:afe1a12a0676a2c69dc36d18b00558e47ca0c81a2790bc5033af5c3c5fd670fc@Artifacts/evidence/HFS-C-0099/acceptance.yaml

- [x] `HFS-C-0100` Accept zero-byte patches in the independent LOC audit gate.
  - `kind`: validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"python","allowed":["python"],"artifact_role":"Independent execution-control LOC auditor and regression only; never linked into or shipped with the HarnessFS product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3200,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0098]`
  - `owned_paths`: `tools/harnessfs_loc_auditor.py`, `tools/harnessfs_execution_controller.py`, `tools/harnessfs_execution_authority.py`, `tests/test_harnessfs_execution_controller.py`
  - `deliverable`: append-only generation-5 authority and an independent LOC audit path that treats an exactly zero-byte patch as a valid zero-numstat input without weakening checksum, changed-path, event-replay, cumulative-LOC, or strict budget checks
  - `acceptance`: the generation-5 WAL is append-only and preserves every predecessor byte; the independent auditor passes an exact empty patch only with empty current-patch stats and rejects inconsistent evidence, the full canonical controller suite plus `validate-authority` and `validate-only` pass, and the validation worker changes no canonical source
  - `validation`: `["item-loc-budget"]`
  - `evidence`: sha256:bc7922ab3f401c2f168511523dcb0bb4b6206bc737e921392be9d6e40178c404@Artifacts/evidence/HFS-C-0100/acceptance.yaml

- [x] `HFS-C-0101` Make generation-gate regressions independent of live checklist marks.
  - `kind`: validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"python","allowed":["python"],"artifact_role":"Execution-authority and regression-fixture repair only; never linked into or shipped with the HarnessFS product","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":3200,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0100]`
  - `owned_paths`: `tools/harnessfs_execution_controller.py`, `tools/harnessfs_execution_authority.py`, `tests/test_harnessfs_execution_controller.py`
  - `deliverable`: append-only generation-6 authority plus a generation-gate regression fixture whose pending and accepted phases are explicit test inputs rather than accidental reads of mutable live checklist marks
  - `acceptance`: the generation-6 WAL preserves every predecessor byte, the regression deterministically proves `HFS-C-0100` then `HFS-C-0101` then `HFS-C-0099` admission across explicit mark/gate transitions, the full canonical controller suite plus `validate-authority` and `validate-only` pass before and after `HFS-C-0101` acceptance, and the validation worker changes no canonical source
  - `validation`: `["item-loc-budget"]`
  - `evidence`: sha256:232c7c24379ae7f697c703a749aef153e49cf1cd501479608a48369dd5c07414@Artifacts/evidence/HFS-C-0101/acceptance.yaml

- [x] `HFS-C-0103` Assemble a real one-host serving FUSE deployment.
  - `kind`: implementation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["c11","cpp20","python"],"artifact_role":"one-host product assembly plus repository-local structural attribution","ffi":"c_abi:libfuse_syscall"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4800,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0010, HFS-C-0012, HFS-C-0014, HFS-C-0015, HFS-C-0016, HFS-C-0017, HFS-C-0018]`
  - `owned_paths`: `include/harnessfs/one_host/**`, `src/one_host/**`, `include/harnessfs/control/**`, `src/control/**`, `src/cli/**`, `include/harnessfs/client/core/**`, `src/client/core/**`, `src/client/mount/**`, `src/client/namespace_backend/**`, `include/harnessfs/rpc/service/**`, `src/daemon/core/**`, `src/rpc/service/**`, `tests/cpp/one_host/**`, `tests/cpp/cli/**`, `tests/cpp/client/core/**`, `tests/cpp/rpc/core/**`, `tests/acceptance/m1/deployment/**`
  - `deliverable`: executable one-host assembly that durably advances a sealed cluster from PENDING to SERVING, wires `hfs` and `hfsd` through the real low-level libfuse mount, namespace, publication, locator, recovery, and block-device store, and preserves the same namespace across remount and restart
  - `acceptance`: from a clean task-owned sparse 1 TiB device, only a successfully reopened durable store and namespace may transition PENDING to SERVING; `hfs mount` establishes an actual `fuse.harnessfs` mount rather than a host-directory or model substitute; nonempty create, read, write, truncate, sparse, rename, unlink, fsync, unmount, clean restart, and forced-restart probes preserve committed data; missing or corrupt backing state fails closed without serving; and a clean-deployment integration profile proves process cleanup and zero leaked mounts
  - `registers_profiles`: `["one-host-deployment"]`
  - `validation`: `["cpp-build","cpp-unit","storage-restart","mount-smoke","CLI-integration","item-loc-budget"]`
  - `evidence`: sha256:23afdf04295189eff2a1942dd1ec8be22a6421212b80f84965f561d1f5e9ed16@Artifacts/evidence/HFS-C-0103/acceptance.yaml

- [x] `HFS-C-0104` Complete the mounted POSIX FUSE operation surface.
  - `kind`: implementation and validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"mixed","allowed":["c11","cpp20"],"artifact_role":"one-host low-level FUSE and durable namespace repair","ffi":"c_abi:libfuse_syscall"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4800,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0019, HFS-C-0071, HFS-C-0103]`
  - `owned_paths`: `include/harnessfs/client/core/**`, `src/client/core/**`, `src/client/mount/**`, `include/harnessfs/one_host/**`, `src/one_host/**`, `tests/cpp/client/core/**`, `tests/cpp/one_host/**`, `tests/acceptance/m1/deployment/**`
  - `deliverable`: a root-compatible real fuse.harnessfs deployment whose low-level callback bridge and durable one-host namespace implement the complete registered M1 directory, metadata, file, mapping, allocation, locking, synchronization, and cleanup operation surface without host-filesystem substitution
  - `acceptance`: from a new task-owned sparse 1 TiB device and fresh build, a live fuse.harnessfs mount admits the registered effective-UID-0 isolated runner, native mkdir and readdir succeed, all 8 fixed fsx seeds complete 20,000 operations each (160,000 total) with all 7 required operation classes, all 22 reviewed runnable xfstests cases, including generic/105 ACL permission semantics and generic/539 punched-hole SEEK_HOLE semantics, pass twice in exact order (44 executions) with zero skips, not-runs, failures, interruptions, missing logs, or incomplete summaries, the exact mount-smoke selector satisfies its registered oracle, restart preserves committed namespace and data, and task-created mounts and processes are fully cleaned
  - `validation`: `["cpp-build","cpp-unit","mount-smoke","one-host-deployment","posix","item-loc-budget"]`
  - `evidence`: sha256:4136b06c274b3a7059136255062930e88a9189e8f2c593e60fe5f69715d3ff53@Artifacts/evidence/HFS-C-0104/acceptance.yaml

- [_] `HFS-C-0054` Run representative harness A/B comparisons.
  - `kind`: release gate
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"benchmark_validation","ffi":"file_evidence"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1950,"max_exclusive":5000}`
  - `design_ref`: §12.1 gate 10
  - `depends_on`: `[HFS-C-0046, HFS-C-0090]`
  - `owned_paths`: `tests/release/HFS-C-0054/**`, `Artifacts/evidence/HFS-C-0054/**`
  - `deliverable`: complete public Git/archive/build/dataset and microbenchmark A/B report against local NVMe, NFSv4.2, BeeGFS, and CephFS
  - `acceptance`: every preregistered Community benchmark-contract cell and repetition is present or carries a preregistered machine-evaluated failure, all outputs verify, configurations and raw evidence are public, the disclosed composite/floor gates pass, every advertised superiority statement has its complete paired 95% confidence interval beyond the 5% practical-advantage boundary, ties/inconclusive results/regressions are published, and local NVMe remains a labeled ceiling rather than a false durability-equivalent win
  - `validation`: `["benchmark","item-loc-budget"]`
  - `evidence`: self_tested:sha256:51145b96332f48f16e2d00302edbd72c5215b1a3918fbf4dca8fbc066f44601d@Artifacts/handoffs/HFS-C-0054/hfs-c-0054-1786656485-c5f84848d7/attempt-004/handoff.json

- [ ] `HFS-C-0062` Independently audit benchmark completeness and anti-cherry-picking.
  - `kind`: release gate
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"independent_auditor","ffi":"file_evidence"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4050,"max_exclusive":5000}`
  - `design_ref`: §12.1 gate 10 and §6.1
  - `depends_on`: `[HFS-C-0054, HFS-C-0055, HFS-C-0090]`
  - `owned_paths`: `tools/benchmark_audit/**`, `tests/benchmark_audit/**`, `tests/release/HFS-C-0062/**`, `Artifacts/evidence/HFS-C-0062/**`
  - `deliverable`: independent public verifier and signed audit report for the complete preregistered benchmark evidence ledger
  - `acceptance`: from only the preregistration manifest and public raw artifacts, an independent environment verifies timestamp/digest ordering, enumerates every required topology/system/cache/fault/workload/repetition cell, retains failed and excluded runs, validates resource and durability equivalence, recomputes all samples, paired 95% bootstrap intervals, composite scores and pass/fail decisions exactly, detects fixtures that omit or alter any cell/configuration/result, and confirms every published performance sentence is entailed by a passing preregistered oracle; any unexplained absence, post-result protocol change, selective retune, or unsupported superiority claim blocks `[x]`
  - `registers_profiles`: `["benchmark-audit"]`
  - `validation`: `["benchmark","item-loc-budget"]`
  - `evidence`: pending

- [ ] `HFS-C-0093` Audit the public export, history, and evidence retrieval.
  - `kind`: release validation
  - `change_class`: code-bearing
  - `technology`: `{"primary":"rust","allowed":["rust"],"artifact_role":"independent_auditor","ffi":"file_evidence"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":4500,"max_exclusive":5000}`
  - `design_ref`: §12.1 gate 1
  - `depends_on`: `[HFS-C-0054, HFS-C-0055, HFS-C-0058, HFS-C-0062, HFS-C-0091, HFS-C-0092]`
  - `owned_paths`: `tools/release/public_audit/**`, `tests/release/public_audit/**`, `Docs/releases/community/public_audit/**`, `Artifacts/evidence/HFS-C-0093/**`
  - `deliverable`: independent secret/proprietary/history/source-completeness scanner, public artifact retrieval verifier, and complete open-source release profile
  - `acceptance`: from a clean public export and immutable manifests, history and tree scans find no secret, credential, private Enterprise source, proprietary dependency, unlicensed first-party file, or missing shipped source; every release, test, fault, benchmark, SBOM, and provenance artifact is publicly retrievable and checksum-valid, positive leak/omission/substitution fixtures fail, and the bootstrap profile reproduces the complete audit without private state
  - `registers_profiles`: `["open-source-release"]`
  - `validation`: `["rust-build","rust-unit","package","edition-membership","benchmark","benchmark-audit","item-loc-budget"]`
  - `evidence`: pending

- [ ] `HFS-C-0061` Accept the reproducible open-source Community release.
  - `kind`: release gate
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"release_acceptance","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1100,"max_exclusive":5000}`
  - `design_ref`: §12.1 gate 1
  - `depends_on`: `[HFS-C-0091, HFS-C-0092, HFS-C-0093]`
  - `owned_paths`: `Artifacts/evidence/HFS-C-0061/**`
  - `deliverable`: Master acceptance manifest for the complete public-source, licensing, provenance, reproducibility, source-correspondence, history-cleanliness, and artifact-retrieval contract
  - `acceptance`: the frozen `open-source-release` profile passes from only the public export; Master verifies the evidence closure from `HFS-C-0091` through `HFS-C-0093`, reconciles exact tag/archive/package/SBOM/provenance and public-evidence digests, and records no source, legal, secret, proprietary, reproducibility, correspondence, or retrieval exception
  - `validation`: `["open-source-release","item-loc-budget"]`
  - `evidence`: pending

- [ ] `HFS-C-0060` Accept the HarnessFS Community release blueprint.
  - `kind`: final Master gate
  - `change_class`: non-code
  - `technology`: `{"primary":"not_applicable","allowed":[],"artifact_role":"final_master_gate","ffi":"none"}`
  - `loc_budget`: `{"metric":"canonical_handwritten_delta_ploc_v1","planned_max":1350,"max_exclusive":5000}`
  - `depends_on`: `[HFS-C-0047, HFS-C-0048, HFS-C-0049, HFS-C-0051, HFS-C-0052, HFS-C-0053, HFS-C-0054, HFS-C-0055, HFS-C-0056, HFS-C-0057, HFS-C-0058, HFS-C-0059, HFS-C-0061, HFS-C-0062, HFS-C-0102, HFS-C-0105]`
  - `owned_paths`: `Artifacts/evidence/HFS-C-0060/**`
  - `deliverable`: immutable Community contract and acceptance manifest with `final_master_gate_id: HFS-C-0060`, covering implementation, validation, security, HA, snapshot/backup, performance, open-source publication, and every completion or phase-handoff surface
  - `acceptance`: after every other Community item is in this node's dependency closure and `[x]`, Master atomically enters Community phase drain without deleting controller state, disables new Community claims, harvests and resolves every claim/handoff/integration/repair/validator, locks and reruns the complete final registry from a clean public source checkout, and proves the parser count and closure; Master then writes and fsyncs a durable release-manifest candidate as this item's sole evidence artifact containing `final_master_gate_id: HFS-C-0060`, the selector structural digest, source/package/SBOM digests, feature and operation IDs, wire/on-disk schema IDs, security invariants, two-to-four-node topology/layout coverage, profile/case/result and predecessor-LOC-report digests, the fixed terminal-reconciliation path/schema, public artifact references, and the exact successor baseline, but never its own LOC-report or reconciliation digest; Master also freezes without committing the exact normalized manifest-evidence/`[x]`/derived-state patch, and the physical-delta auditor records that generated patch and manifest while the final product-PLOC aggregate counts their pinned generator, inputs, templates, and any executable registry payload exactly once; the auditor then durably writes exact generated `Artifacts/execution/final_loc/community.yaml`, proving executor/auditor pairs for exactly every current static and dynamically admitted Community ID with every total below 5000 and at or below immutable `planned_max`; only then may the canonical Master use its provenance-bound acceptance transaction to commit exactly the audited patch bytes (the controller may commit Master-signed bytes atomically but is never the accepting actor); afterward the identity-scoped post-state principal creates and fsyncs exact `Artifacts/evidence/HFS-C-0060/post_state_commit.yaml` as the external immutable Community post-state capsule index binding the release-manifest content digest, final-LOC-reconciliation digest, and canonical accepted checklist-state digest, and that external index is excluded from this item's evidence-artifact and checklist-state inputs
  - `validation`: `["@final-registry","item-loc-budget"]`
  - `evidence`: pending

## 9. Completion, Promotion, and Cleanup Gate

After `HFS-C-0060` is `[x]`, its external Community post-state capsule index is
durable and verified, the canonical recount proves zero `[ ]`, zero `[_]`, every
current static and dynamically admitted Community item `[x]`, and no Community
claim, handoff, integration, repair,
or validator pending, the frozen `run_mode` selects one terminal action.

For `community_only`, completion cleanup becomes authorized. The
identity-scoped terminal-drained cleanup principal removes its exact cron
marker, stops its scheduler and each task-local tmux server, terminates only
task-attributable descendants, removes controller runtime after all references
are resolved, and runs `@cleanup-post-check` immediately and again after one
frozen scheduler interval. It writes the durable, checksummed cleanup report under
`Artifacts/evidence/completion_cleanup/**` only after both absence checks prove
global absence of this controller's cron marker, scheduler, all task processes,
sockets, locks, claims, handoffs, integrations, repairs, validators, and runtime
roots.

For `community_then_enterprise`, no shared controller runtime is deleted. The
Master verifies the sealed successor pins the exact `HFS-C-0060` manifest,
public source tag, package, schemas, SBOM, security invariants, final registry,
and benchmark-case digests. It then executes the admission-drain, Community
task-local absence proof, phase report, and complete five-tuple CAS in the exact
Section 1 order. The report under
`Artifacts/evidence/community_phase_handoff/**` proves absence only of
Community claims, handoffs, integrations, repairs, validators, task processes,
tmux sockets, task locks, and task roots; it separately inventories every
retained shared cron marker, scheduler identity, selector, repository lease,
queue, registry, lock, and runtime path required by Enterprise. Shared-surface
absence is neither required nor permitted at this boundary.

Community-only completion is true only from the global cleanup report. A
two-phase Community handoff is true only from the Community-local absence
report, retained-shared inventory, committed new selector tuple, and transition
crash matrix; it is not terminal controller completion. Cleanup and phase
handoff are idempotent and identity-scoped; neither kills unrelated host
processes nor deletes canonical source, accepted tests, specifications, public
artifacts, or durable evidence references.
