# Community edition boundary and extension ABI

Status: accepted implementation decision for HFS-C-0036.

## Boundary

Community owns the edition decision, topology interpretation, mutation order,
and every correctness invariant. The built-in decision admits net storage-node
membership from two through four. Clients and metadata-only witnesses do not
affect the count. A role conversion to `storage` does. Once four storage nodes
exist, node five and every later net expansion returns the stable,
non-mutating `enterprise_required` result.

Rejoining the same fenced identity, shrinking, and replacing one fenced storage
identity with exactly one new storage identity are continuity operations.
They do not require an extension, including when an already accepted cluster
has more than four storage nodes. This ensures that loss or expiry of Enterprise
authority cannot prevent evacuation or recovery.

The decision table is:

| Proposed change | Built-in result |
|---|---|
| storage node 2, 3, or 4 | `admitted` |
| client or metadata-only witness | `admitted`, storage count unchanged |
| same-identity fenced rejoin | `admitted`, continuity |
| fenced one-for-one storage replacement | `admitted`, continuity |
| shrink or storage-to-non-storage conversion | `admitted`, no expansion |
| storage node 5, later net join, or conversion to storage above four | `enterprise_required`, plan only |

## ABI contract

`include/harnessfs/edition/extension.h` is the complete public C11 ABI. Version
1 is synchronous and allocation-free. It uses fixed-width integers, explicit
structure sizes, an exact ABI version, bounded exact identities, zero-reserved
fields, a borrowed opaque context, and one decision function. The caller owns
all inputs and outputs; an extension may not retain pointers. No STL object,
exception, allocator ownership, callback, key, verifier, or network endpoint
crosses the ABI.

Trust is loader-owned metadata and is not an assertion made by the extension.
The Community component intentionally contains no entitlement verifier. An
absent, untrusted, incompatible, failed, unwinding, or malformed candidate is
not called or is discarded as appropriate, and produces the same public
`enterprise_required` result. A trusted compatible extension can widen only a
net-expansion decision up to its release-bound validated ceiling. It is never
consulted for the Community range or continuity, so it cannot withhold those
operations.

## Enforcement order

Planning has no mutation authority. Apply re-derives the current decision,
checks the versioned plan identity, and then requires Community-owned proof of:

- mutually authenticated TLS;
- the checksum policy;
- current fencing;
- repair-reserve preservation;
- backup/recovery preservation;
- explicit plan confirmation; and
- live Raft quorum at the bound topology epoch.

The RPC payload cannot supply these booleans. Its handler receives safety state
separately from the authenticated Community transport and local control plane.

Only after every check passes may the coordinator call the mutation port, in
the order Raft membership commit, device formatting, then shard-placement
activation. CLI planning and the direct RPC handler use the same coordinator.
A denial is returned as a stable plan-only response and reaches none of those
mutation calls.

The Community implementation adds no third-party library, private artifact,
closed source, proprietary verifier, embedded key, license file, outbound
socket, or network-license dependency. Its build and tests are fully registered
through owned self-registering module manifests.
