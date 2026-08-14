#!/bin/sh
set -eu

if [ "$#" -lt 5 ]; then
  exit 2
fi

parent_pid=$1
lifetime_seconds=$2
pid_file=$3
log_file=$4
shift 4
child_pid=

cleanup() {
  trap - EXIT HUP INT TERM
  if [ -n "${child_pid}" ] && kill -0 "${child_pid}" 2>/dev/null; then
    kill -TERM "${child_pid}" 2>/dev/null || true
    attempts=0
    while kill -0 "${child_pid}" 2>/dev/null && [ "${attempts}" -lt 50 ]; do
      sleep 0.1
      attempts=$((attempts + 1))
    done
    if kill -0 "${child_pid}" 2>/dev/null; then
      kill -KILL "${child_pid}" 2>/dev/null || true
    fi
    wait "${child_pid}" 2>/dev/null || true
  fi
}
trap cleanup EXIT HUP INT TERM

: >"${log_file}"
"$@" >>"${log_file}" 2>&1 &
child_pid=$!
printf '%s\n' "${child_pid}" >"${pid_file}"

ticks=0
maximum_ticks=$((lifetime_seconds * 10))
while kill -0 "${child_pid}" 2>/dev/null; do
  if ! kill -0 "${parent_pid}" 2>/dev/null; then
    exit 0
  fi
  if [ "${ticks}" -ge "${maximum_ticks}" ]; then
    exit 124
  fi
  sleep 0.1
  ticks=$((ticks + 1))
done

wait "${child_pid}"
status=$?
child_pid=
exit "${status}"
