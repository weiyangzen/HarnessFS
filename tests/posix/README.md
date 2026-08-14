# HarnessFS one-host POSIX profile

This directory is the reviewed `posix` validation profile. It runs only against
an already-mounted `fuse.harnessfs` filesystem and fails closed if the mount,
upstream source, inventory, prerequisites, repetitions, or result accounting
drift. A local block filesystem can be used only by the executable's built-in
self-test; it cannot produce profile acceptance.

`suite.tsv` pins xfstests commit
`acb6d4cb84205a8e3f19ca470cfcf7bf6d93a509`, the upstream `ltp/fsx.c`
digest, seven required fsx operation classes, eight fixed seeds, 20,000
operations per seed, 22 runnable generic cases (including ACL case 105 and
punched-hole seek case 539), and two exact-order xfstests iterations. All 797 generic scripts in that revision are classified: an
explicit include, an explicit notable exclusion, or the frozen default
`non_goal_generic_breadth`. Reason classes are limited to `non_goal` and
`kernel_limitation`. `contract.tsv` maps every applicable Design section 11
one-host POSIX/resource behavior to a native probe, fsx operation, included
generic case, accepted dependency, or explicit non-goal/kernel limitation.

The runner disables fsx operations that HarnessFS V1 does not claim
(direct/AIO, reflink/dedupe/copy/exchange/collapse/insert range, atomic write,
and dontcache modes). It retains buffered and mapped reads/writes, truncate,
preallocation, keep-size preallocation, hole punching, close/reopen, and
per-write synchronization. Every required operation must appear as a
non-skipped operation in every seed's recorded log. A zero exit alone is not
sufficient.

Build the pinned xfstests checkout with its documented dependencies and supply
a no-sections xfstests config dedicated to HarnessFS. The config must use
`FSTYP=fuse`, `FUSE_SUBTYP=.harnessfs`, and the exact test mount passed to the
runner; a separate HarnessFS scratch mount may be provided. The mount helper,
daemon lifecycle, credentials, and quota setup are fixtures owned by the test
environment, not this profile.

After a `cpp-unit` build, run:

```text
hfs_posix_profile run \
  --target /mnt/harnessfs-test \
  --xfstests-root /opt/xfstests-acb6d4c \
  --xfstests-config /run/harnessfs/xfstests.config \
  --artifacts /var/tmp/harnessfs-posix-result
```

The artifact directory must not already exist. It receives the complete native
probe, fsx, operation-record, and xfstests logs plus `summary.tsv`. Any skip,
not-run case, failure, missing operation, unexpected case count, dirty/past-tip
upstream checkout, wrong mount type, or incomplete artifact is a profile
failure. Re-run in a new artifact directory; results are never overwritten.

The CTest entry invokes the no-argument self-test. It checks inventory closure,
contract references, parser fail-closed behavior, and native POSIX probes in a
private temporary directory. It does not claim that a non-FUSE directory has
qualified HarnessFS.
