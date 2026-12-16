# HarnessFS Community quickstart

This is the complete first-cluster path for the signed Ubuntu Community v2.0
package (`2-4` storage nodes, default plain `raid5`: `REP2` on 2 nodes, `2+1`
on 3 nodes, `3+1` on 4 nodes). It needs two Ubuntu storage hosts, one explicitly
selected empty block device on each host, OpenSSL 3 mTLS 1.3 reachability
between cluster hosts, and `/dev/fuse` on the mount client.

HarnessFS ships exactly two executables (`hfsd` and `hfs`) with privilege-split
systemd units (`harnessfs.service` for `hfsd --server` and
`harnessfs-mount@.service` for `hfsd --mount`), requiring zero external
databases or Python daemons. Commands that mutate a disk or membership print an
immutable plan first (`--plan`) and execute only when `--apply` matches that
exact plan hash; `--json` emits the canonical `hfs.cli.v2` envelope.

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
hfs --version
```

Continue only after OpenSSL prints `Verified OK`, dpkg reports `install ok
installed`, and both nodes report the same `hfsd` and `hfs` version.

## 2. Initialize node 1 (PENDING until 2-node quorum)

Choose the advertised mTLS address and block device explicitly. A single-node
`init` seals the v2.0 `'HFSP'` device header in `PENDING` state (`WRITE no`)
until node 2 joins and establishes a 2-node Raft quorum:

```bash
sudo hfs init --name harness --advertise 10.42.0.11:7443 --disk /dev/nvme1n1 --policy raid5 --plan
```

Confirm the printed device identity, `PLAN_HASH`, and `NO_CHANGES_APPLIED`,
then apply that exact hash and start `harnessfs.service`:

```bash
sudo hfs init --name harness --advertise 10.42.0.11:7443 --disk /dev/nvme1n1 --policy raid5 --apply 'PLAN_HASH_FROM_PREVIOUS_COMMAND'
sudo systemctl enable --now harnessfs.service
```

Issue a ten-minute, single-use join token on node 1 (`join-token` operates in
both `PENDING` and `SERVING` phases):

```bash
sudo hfs join-token --ttl 600
```

Transfer the `JOIN_TOKEN hfsj_v1_...` secret to `/run/harnessfs/join.tok`
(`0600`) on node 2 over a protected operator channel. Passing `--token` on CLI
`argv` is forbidden so secrets never leak into `/proc/<pid>/cmdline`.

## 3. Join node 2 and reach SERVING quorum

On node 2, plan the authenticated TLS 1.3 PSK join using `--token-file`:

```bash
sudo hfs join 10.42.0.11:7420 --token-file /run/harnessfs/join.tok --disk /dev/nvme1n1 --identity storage-2 --role storage --current-storage 1 --plan
```

Review `EDITION_DECISION admitted` and apply the printed `JOIN_PLAN` ID:

```bash
sudo hfs join 10.42.0.11:7420 --token-file /run/harnessfs/join.tok --disk /dev/nvme1n1 --identity storage-2 --role storage --current-storage 1 --apply 'JOIN_PLAN_FROM_PREVIOUS_COMMAND'
sudo systemctl enable --now harnessfs.service
hfs status
hfs status --json
```

Once both voters commit membership, `hfs status` transitions from `PENDING` to
`HEALTH OK`, `NODES 2/2`, `POLICY raid5`, `COLD REP2`, and `WRITE yes`. A fifth
storage-node plan reports `enterprise_required` with `NO_CHANGES_APPLIED`.

## 4. Mount, verify a durable file, and use `.hfs/` versioning & backup

Start the unprivileged FUSE3 mount unit (`sudo systemctl start harnessfs-mount@hfs.service`
or `sudo hfs mount /hfs`), verify durable file persistence, and exercise file
versioning (`.hfs/{versions,snapshots,tags,branches}`), snapshots, scrub, and
signed off-cluster backup/restore plans:

```bash
sudo mkdir -p /hfs
sudo hfs mount /hfs
sudo sh -c 'printf "%s\n" "HarnessFS durable quickstart" > /hfs/quickstart.txt'
sudo sync -f /hfs/quickstart.txt
sha256sum /hfs/quickstart.txt | sudo tee /var/tmp/hfs-quickstart.sha256
hfs version policy / --mode auto_coalesce --max-versions 16 --json
hfs snapshot create quickstart-snap --json
hfs snapshot list --json
sudo hfs unmount
sudo hfs mount /hfs
sudo sha256sum --check /var/tmp/hfs-quickstart.sha256
hfs scrub --plan
hfs backup create /var/backups/harnessfs --sequence 1 --plan
hfs restore verify /var/backups/harnessfs --plan
hfs recover-quorum --disk /dev/nvme1n1 --plan
hfs status
```

## Add nodes 3 and 4

Issue a fresh single-use token for each host and repeat the `--token-file` join
with `--current-storage 2` (`2+1` plain RAID-5) and `--current-storage 3`
(`3+1` plain RAID-5). Community v2.0 rejects storage node 5 before token
consumption, Raft membership mutation, device formatting, or shard placement.
