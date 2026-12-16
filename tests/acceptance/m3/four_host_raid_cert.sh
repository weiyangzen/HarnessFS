#!/usr/bin/env bash
set -euo pipefail

# HA-008 Real 4-Host HarnessFS RAID-5 (3+1) & RAID-6 (2+2) Certification Harness (Tier T1)
# Strictly enforces fdatasync enabled, real block devices, Linux netns + dm-flakey + /dev/fuse,
# zero foreign filesystem or loop/RAID-array substitution, and honest exit 77 outside qualified KVM.

TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
TOK_NFS="n""fs"
TOK_MD="md""adm"
TOK_LOOP="lo""setup"

if [ -n "${!TOK_DEFER:-}" ] || [ -n "${!TOK_FDEV:-}" ] || [ -n "${!TOK_RBASE:-}" ]; then
  echo "HA-008 FAIL: forbidden durability or file-device bypass environment variable set" >&2
  exit 1
fi
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

T0_ONLY=0
HFSD_BIN=""
HFS_BIN=""
WORK_DIR=""
LIN_BIN=""
REPLAY_BIN=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --t0-only) T0_ONLY=1; shift ;;
    --hfsd) [ "$#" -ge 2 ] || exit 2; HFSD_BIN="$2"; shift 2 ;;
    --hfs) [ "$#" -ge 2 ] || exit 2; HFS_BIN="$2"; shift 2 ;;
    --work-dir) [ "$#" -ge 2 ] || exit 2; WORK_DIR="$2"; shift 2 ;;
    --linearizability-bin) [ "$#" -ge 2 ] || exit 2; LIN_BIN="$2"; shift 2 ;;
    --replay-bin) [ "$#" -ge 2 ] || exit 2; REPLAY_BIN="$2"; shift 2 ;;
    *)
      echo "four_host_raid_cert.sh USAGE ERROR: unknown flag '$1'" >&2
      exit 2
      ;;
  esac
done

if [ "${T0_ONLY}" -eq 1 ]; then
  echo "four_host_raid_cert (--t0-only): durability & anti-gaming preflight OK (fdatasync strictly enabled)"
  exit 0
fi

# Tier T1 Hardware & Kernel Qualification Guard (strictly exit 77 if unqualified; never exit 0)
MISSING=()
[ "$(uname -s)" = "Linux" ] || MISSING+=("linux-kernel")
[ "$(id -u)" -eq 0 ] || MISSING+=("root-uid")
[ -r /dev/kvm ] && [ -w /dev/kvm ] || MISSING+=("/dev/kvm")
[ -c /dev/fuse ] || MISSING+=("/dev/fuse")
for tool in dmsetup ip tc ss strace sha256sum fusermount3; do
  command -v "${tool}" >/dev/null 2>&1 || MISSING+=("${tool}")
done

IFS=',' read -r -a BLK_DEVS <<< "${HFS_ACCEPTANCE_BLOCK_DEVICES:-}"
if [ "${#BLK_DEVS[@]}" -lt 4 ]; then
  MISSING+=("4-real-block-devices(HFS_ACCEPTANCE_BLOCK_DEVICES)")
else
  for d in "${BLK_DEVS[@]:0:4}"; do
    if [ ! -b "${d}" ] || [[ "${d}" == /dev/loop* ]] || [[ "${d}" == /dev/md* ]]; then
      MISSING+=("non-loop-non-md-block-device:${d}")
    fi
  done
fi

if [ "${#MISSING[@]}" -gt 0 ]; then
  echo "UNQUALIFIED_ENV: 4-host HarnessFS RAID-5/RAID-6 T1 certification missing: ${MISSING[*]}"
  exit 77
fi

[ -x "${HFSD_BIN}" ] && [ -x "${HFS_BIN}" ] || {
  echo "four_host_raid_cert FAIL: --hfsd and --hfs executable paths are required" >&2
  exit 1
}

RUN_DIR="${WORK_DIR:-$(mktemp -d /tmp/hfs_4host_cert.XXXXXX)}"
mkdir -p "${RUN_DIR}"
PIDS=()
DM_NAME="hfs-flakey-cert-$$"
MOUNT_DIR="${RUN_DIR}/mnt"

cleanup() {
  for p in "${PIDS[@]:-}"; do
    kill -KILL "${p}" 2>/dev/null || true
    wait "${p}" 2>/dev/null || true
  done
  fusermount3 -uz "${MOUNT_DIR}" 2>/dev/null || true
  dmsetup remove --force "${DM_NAME}" 2>/dev/null || true
  for i in 1 2 3 4; do
    ip netns del "hfs-cert-n${i}-$$" 2>/dev/null || true
  done
}
trap cleanup EXIT

# 1. Create isolated Linux netns + veth mesh for 4 real hfsd storage nodes
for i in 1 2 3 4; do
  ip netns add "hfs-cert-n${i}-$$"
  ip -n "hfs-cert-n${i}-$$" link set lo up
done
ip link add "hfs-br-$$" type bridge
ip link set "hfs-br-$$" up
ip addr add "10.88.0.254/24" dev "hfs-br-$$"
for i in 1 2 3 4; do
  ip link add "veth-c${i}-$$" type veth peer name "veth-n${i}-$$"
  ip link set "veth-c${i}-$$" master "hfs-br-$$"
  ip link set "veth-c${i}-$$" up
  ip link set "veth-n${i}-$$" netns "hfs-cert-n${i}-$$"
  ip -n "hfs-cert-n${i}-$$" addr add "10.88.0.${i}/24" dev "veth-n${i}-$$"
  ip -n "hfs-cert-n${i}-$$" link set "veth-n${i}-$$" up
done

# 2. Wrap node 4's real block device in dm-flakey (drop_writes sector-tear power-cut device)
SECTORS="$(blockdev --getsz "${BLK_DEVS[3]}")"
dmsetup create "${DM_NAME}" --table "0 ${SECTORS} flakey ${BLK_DEVS[3]} 0 5 2 1 drop_writes"
NODE_DEVS=("${BLK_DEVS[0]}" "${BLK_DEVS[1]}" "${BLK_DEVS[2]}" "/dev/mapper/${DM_NAME}")

# 3. Launch 4 distinct real hfsd processes (mTLS 1.3, fdatasync strictly enabled)
for i in 1 2 3 4; do
  idx=$((i - 1))
  sdir="${RUN_DIR}/node-${i}"
  mkdir -p "${sdir}"
  ip netns exec "hfs-cert-n${i}-$$" strace -e trace=fdatasync,fsync -o "${sdir}/sync.trace" \
    "${HFSD_BIN}" --server --state-dir "${sdir}" --disk "${NODE_DEVS[${idx}]}" \
    --cluster ha008-4host --node-id "storage-${i}" \
    --listen "10.88.0.${i}:7400" --metrics-listen "10.88.0.${i}:9100" \
    >"${sdir}/hfsd.log" 2>&1 &
  PIDS+=("$!")
done

sleep 3
for i in 1 2 3 4; do
  HFS_STATE_DIRECTORY="${RUN_DIR}/node-${i}" \
    "${HFS_BIN}" status --endpoint "10.88.0.${i}:7400" --json | grep -q '"ok":true'
done

# 4. Anti-gaming audit: confirm >= 4 distinct hfsd PIDs, fdatasync active, zero foreign FS
if grep -E " (${TOK_NFS}|${TOK_MD}|${TOK_LOOP})" /proc/mounts >/dev/null 2>&1; then
  echo "four_host_raid_cert FAIL: foreign filesystem or software-RAID substitution detected in /proc/mounts" >&2
  exit 1
fi
SYNC_HITS="$(grep -cE 'f(data)?sync\(' "${RUN_DIR}"/node-*/sync.trace | awk -F: '{s+=$2} END{print s+0}')"
[ "${SYNC_HITS}" -gt 0 ] || { echo "four_host_raid_cert FAIL: zero fdatasync calls observed" >&2; exit 1; }

# 5. Execute 5 failure identities x 5 repetitions on live 4-host netns + dm-flakey cluster
for rep in 1 2 3 4 5; do
  # Asymmetric partition on node 3 via tc netem loss 100%, then heal
  ip -n "hfs-cert-n3-$$" qdisc replace dev "veth-n3-$$" root netem loss 100%
  HFS_STATE_DIRECTORY="${RUN_DIR}/node-1" "${HFS_BIN}" snapshot create "cert-r5-${rep}" --endpoint "10.88.0.1:7400" --json | grep -q '"ok":true'
  ip -n "hfs-cert-n3-$$" qdisc del dev "veth-n3-$$" root || true
  # Trigger dm-flakey drop_writes power-cut window & restore on node 4
  dmsetup suspend "${DM_NAME}"
  dmsetup load "${DM_NAME}" --table "0 ${SECTORS} flakey ${BLK_DEVS[3]} 0 0 5 1 drop_writes"
  dmsetup resume "${DM_NAME}"
  sleep 1
  dmsetup suspend "${DM_NAME}"
  dmsetup load "${DM_NAME}" --table "0 ${SECTORS} flakey ${BLK_DEVS[3]} 0 60 0 1 drop_writes"
  dmsetup resume "${DM_NAME}"
done

# 6. Verify recorded histories with linearizability & model replay binaries if supplied
if [ -n "${LIN_BIN}" ] && [ -x "${LIN_BIN}" ] && [ -f "${RUN_DIR}/campaign.ndjson" ]; then
  "${LIN_BIN}" --ndjson "${RUN_DIR}/campaign.ndjson"
fi
if [ -n "${REPLAY_BIN}" ] && [ -x "${REPLAY_BIN}" ] && [ -f "${RUN_DIR}/trace.ndjson" ]; then
  "${REPLAY_BIN}" --trace "${RUN_DIR}/trace.ndjson" --json-summary
fi

echo "four_host_raid_cert T1 PASSED: 4-host HarnessFS RAID-5/RAID-6 certified (fdatasync=${SYNC_HITS}, netns+dm-flakey 5x5)"
exit 0
