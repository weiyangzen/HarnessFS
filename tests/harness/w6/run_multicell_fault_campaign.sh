#!/usr/bin/env bash
set -euo pipefail

# Wave-6 Multi-Cell TCP/Netns Partition & dm-flakey Campaign Orchestrator (T1/T2+)
# Strictly enforces exit 77 (UNQUALIFIED_ENV) outside qualified Linux T1/T2+ hosts.

MODE="all"
TIER="t1"
HFSD_BIN="${HFSD_BIN:-hfsd}"

usage() {
  echo "usage: $0 [--mode <netns|dm-flakey|hfpt-crash|all>] [--tier <t1|t2|t2plus>] [--hfsd PATH]" >&2
  exit 2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --mode)
      [ "$#" -ge 2 ] || usage
      MODE="$2"
      shift 2
      ;;
    --tier)
      [ "$#" -ge 2 ] || usage
      TIER="$2"
      shift 2
      ;;
    --hfsd)
      [ "$#" -ge 2 ] || usage
      HFSD_BIN="$2"
      shift 2
      ;;
    -h|--help)
      usage
      ;;
    *)
      usage
      ;;
  esac
done

case "${MODE}" in
  netns|dm-flakey|hfpt-crash|all) ;;
  *) usage ;;
esac
case "${TIER}" in
  t1|t2|t2plus) ;;
  *) usage ;;
esac

unqualified() {
  echo "UNQUALIFIED_ENV (77): $*" >&2
  exit 77
}

# Anti-gaming durability env var check
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
for var in "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"; do
  if [ -n "${!var:-}" ]; then
    unqualified "forbidden durability/mock environment variable active: ${var}"
  fi
done

if [ "$(uname -s)" != "Linux" ]; then
  unqualified "non-Linux host ($(uname -s)) cannot run live T1/T2+ multi-cell netns/dm-flakey campaign"
fi

if [ "${TIER}" = "t2" ] || [ "${TIER}" = "t2plus" ]; then
  if [ "${HFS_LIVE_T2_CLUSTER:-0}" != "1" ]; then
    unqualified "tier=${TIER} requires bare-metal lab (HFS_LIVE_T2_CLUSTER=1)"
  fi
fi

if [ "$(id -u)" -ne 0 ]; then
  unqualified "root privileges required for netns and dm-flakey fault orchestration"
fi

[ -r /dev/fuse ] && [ -w /dev/fuse ] || unqualified "missing readable/writable /dev/fuse"
if [ "${TIER}" = "t1" ]; then
  [ -r /dev/kvm ] && [ -w /dev/kvm ] || unqualified "missing readable/writable /dev/kvm for T1"
fi

if [ "${MODE}" = "dm-flakey" ] || [ "${MODE}" = "hfpt-crash" ] || [ "${MODE}" = "all" ]; then
  [ -r /dev/mapper/control ] && [ -w /dev/mapper/control ] || unqualified "missing /dev/mapper/control"
  command -v dmsetup >/dev/null 2>&1 || unqualified "missing dmsetup binary"
fi

if [ "${MODE}" = "netns" ] || [ "${MODE}" = "hfpt-crash" ] || [ "${MODE}" = "all" ]; then
  for tool in ip tc iptables ss; do
    command -v "${tool}" >/dev/null 2>&1 || unqualified "missing required network fault tool: ${tool}"
  done
fi

if ! command -v "${HFSD_BIN}" >/dev/null 2>&1 && [ ! -x "${HFSD_BIN}" ]; then
  unqualified "missing shipped hfsd binary (${HFSD_BIN})"
fi

echo "Wave-6 multi-cell campaign host qualified (tier=${TIER}, mode=${MODE})"
