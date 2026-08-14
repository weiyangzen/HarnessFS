# HarnessFS Community quickstart

This is the complete first-cluster path for the signed Ubuntu Community
package. It needs two Ubuntu storage hosts, one explicitly selected empty block
device on each host, working name resolution or fixed host addresses, and
`/dev/fuse` on the client. The ten-minute release measurement starts after the
package and its detached signature have downloaded.

HarnessFS does not require Kubernetes, etcd, ZooKeeper, PostgreSQL, an object
store, or a configuration-file edit. Commands that can change a disk or
membership first print an immutable plan. Review the identities in that plan,
then apply its exact hash.

## 1. Verify and install the same package on both nodes

Download `harnessfs_VERSION_ARCH.deb`, `harnessfs_VERSION_ARCH.deb.sig`, and
`harnessfs-release.pub` from the same release. On both nodes, verify before
installation:

```bash
openssl dgst -sha256 -verify harnessfs-release.pub \
  -signature harnessfs_VERSION_ARCH.deb.sig harnessfs_VERSION_ARCH.deb
sudo apt install ./harnessfs_VERSION_ARCH.deb
dpkg-query -W -f='${Status} ${Version}\n' harnessfs
hfsd --version
```

Continue only after OpenSSL prints `Verified OK`, dpkg reports `install ok
installed`, and both nodes show the same version. Never use an unverified
package or copy a plan hash between clusters.

## 2. Initialize node 1

Choose the advertised address and disk explicitly. The first command is
read-only:

```bash
sudo hfs init --name harness --advertise 10.42.0.11 \
  --disk /dev/nvme1n1 --plan
```

Confirm the printed model, serial/WWN, capacity, signatures, cluster identity,
and `NO_CHANGES_APPLIED`. Apply the `PLAN_HASH` from that same output:

```bash
sudo hfs init --name harness --advertise 10.42.0.11 \
  --disk /dev/nvme1n1 --apply 'PLAN_HASH_FROM_PREVIOUS_COMMAND'
sudo systemctl enable --now harnessfs
```

The packaged service exposes the authenticated bootstrap endpoint on TCP 7420;
allow that port from the other cluster hosts, but not from untrusted networks.
`systemctl is-active harnessfs` must report `active` before issuing a token.

Issue a ten-minute, single-use join token on node 1:

```bash
sudo hfs join-token --ttl 600
```

Copy the `JOIN_TOKEN hfsj_v1_...` value to node 2 over the protected operator
channel. Treat it as a secret; it expires automatically and cannot be reused.

## 3. Join node 2

On node 2, plan the join against node 1. The storage count is derived by the
authenticated endpoint; it is shown here so the edition decision is easy to
audit:

```bash
sudo hfs join 10.42.0.11 --token 'hfsj_v1_...' \
  --disk /dev/nvme1n1 --identity storage-2 --role storage \
  --current-storage 1 --plan
```

Review the endpoint, disk identity, `EDITION_DECISION admitted`, and the
proposed two-node roster. Submit the printed `JOIN_PLAN` through the same
command's authenticated apply path:

```bash
sudo hfs join 10.42.0.11 --token 'hfsj_v1_...' \
  --disk /dev/nvme1n1 --identity storage-2 --role storage \
  --current-storage 1 --apply 'JOIN_PLAN_FROM_PREVIOUS_COMMAND'
```

Wait for `hfs status` to report `NODES 2/2`, `WRITE yes`, and the expected
policy. A net fifth storage-node plan reports `enterprise_required` and
`NO_CHANGES_APPLIED`; clients and metadata-only witnesses do not consume the
Community two-through-four storage-node allowance.

## 4. Mount and verify a durable file

On either authorized client, mount, write, force the file durable, remember its
digest, remount, and verify the bytes:

```bash
sudo mkdir -p /hfs
sudo hfs mount /hfs
sudo sh -c 'printf "%s\n" "HarnessFS durable quickstart" > /hfs/quickstart.txt'
sudo sync -f /hfs/quickstart.txt
sha256sum /hfs/quickstart.txt | sudo tee /var/tmp/hfs-quickstart.sha256
sudo hfs unmount
sudo hfs mount /hfs
sudo sha256sum --check /var/tmp/hfs-quickstart.sha256
hfs status
```

Success is `quickstart.txt: OK`. `hfs status` is bounded to a 120-column,
30-row terminal and contains exactly one `NEXT` command. Stop and follow that
command if health, write admission, or self-healing is degraded.

## Add nodes 3 and 4

Issue a fresh single-use token for each host and repeat the node-2 join with a
unique identity, the next explicit disk, and the observed current storage
count. The Community release admits nodes 3 and 4 with the same binaries. It
rejects node 5 at the edition decision before token consumption, Raft
membership, device formatting, or shard placement.

Before production data, run `hfs scrub --plan` and keep an off-cluster backup.
Backup/empty-cluster restore, upgrade/rollback, snapshot, repair,
rebalance/proof-gated GC, fencing, repair-flow, and foreground-p99 gates are
part of the `community-production` release profile, not optional quickstart
substitutes.
