# Official Community membership oracle

`community-membership-oracle.v1.tsv` is the executable HFS-C-0058 evidence
matrix. The independent Rust release validator builds a Community DEB from the
official packaging definition, extracts it, verifies the archive metadata and
inventory, proves that its `hfs` and `hfsd` bytes are the package inputs, and
drives every `package_cli` row against that extracted `hfs` binary. It also
requires the Community direct-RPC contract for the three `direct_rpc` rows.

Every row is plan-first. The rejection rows require the stable
`enterprise_required` decision with `PLAN_ONLY yes`, and the validator snapshots
local state around every packaged CLI request. The direct-RPC contract records
zero Raft-quorum checks, membership commits, device formats, and placement calls
for the same denied expansions.

This is a support and validation boundary of official HarnessFS Community
packages. HarnessFS is open source, so a downstream fork can change its source;
such a fork is not an official package and is outside this evidence claim.

