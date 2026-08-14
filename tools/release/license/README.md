# Community license scanner

The release metadata tool applies the frozen root `Apache-2.0` grant to every
regular file under the paths in `policy.v1.json`. It rejects a missing path,
symlink, changed license text, unknown embedded SPDX identifier, incomplete
or duplicate component, unpinned source/graph edge, and a discovered dependency
that is absent from the inventory.

Generated SBOM and provenance statements are excluded from their own source
digest to avoid self-reference. They are named explicitly; no wildcard or
directory-wide generated exclusion is accepted.
