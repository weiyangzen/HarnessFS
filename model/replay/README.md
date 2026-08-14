# HarnessFS aggregate replay model

`harnessfs-model-replay` composes the core, namespace, session, and publication
models without inventing a second semantics for any of them. A `HistoryEvent`
can carry every operation exposed by each dependent model. Interleaving is
explicit, deterministic, and atomic at event boundaries.

`ReplayModel::replay` reports the exact failing history index. Successful
events are retained in canonical form alongside the complete component states,
so the same configuration and arbitrary combined history produce byte-identical
output. The namespace operation inventory is frozen in the repository fixture
and checked against all twelve `OperationKind` values by the contract tests.
