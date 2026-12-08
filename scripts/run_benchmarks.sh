#!/usr/bin/env bash
# Same benchmark source (bench/rt_bench.c), same VM shape (QEMU/KVM, 2 vCPUs,
# 1 GiB, -cpu host, -overcommit cpu-pm=on), QNX 8.0 guest vs Ubuntu guest.
# Optional: the bare-metal host as a reference.
#
#   QNX_SSH="-p 2222 root@127.0.0.1"  LINUX_SSH="-p 2223 root@127.0.0.1"  scripts/run_benchmarks.sh
# Output: verification/benchmarks.json
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/verification/bench"
CYCLES="${CYCLES:-20000}"
REPEAT="${REPEAT:-3}"   # every run is kept and reported, none is picked
QNX_SSH="${QNX_SSH:--p 2222 root@127.0.0.1}"
LINUX_SSH="${LINUX_SSH:--p 2223 root@127.0.0.1}"
O=(-o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new)
mkdir -p "$OUT"

# shellcheck disable=SC2086
qssh() { ssh "${O[@]}" $QNX_SSH "$@"; }
# shellcheck disable=SC2086
lssh() { ssh "${O[@]}" $LINUX_SSH "$@"; }
# shellcheck disable=SC2086
qscp() { scp -q "${O[@]}" -P "$(echo $QNX_SSH | awk '{print $2}')" "$1" "$(echo $QNX_SSH | awk '{print $3}'):$2"; }
# shellcheck disable=SC2086
lscp() { scp -q "${O[@]}" -P "$(echo $LINUX_SSH | awk '{print $2}')" "$1" "$(echo $LINUX_SSH | awk '{print $3}'):$2"; }

echo "== QNX 8.0 guest"
qssh 'slay -f supervisor safety_ctrl sensor_rm anomaly_sidecar joint_hw 2>/dev/null; true'
qscp "$ROOT/build/qnx_rt_bench" /tmp/rt_bench
for r in $(seq 1 "$REPEAT"); do
  qssh "/tmp/rt_bench --cycles $CYCLES" > "$OUT/qnx_default.run$r.json"
  qssh "/tmp/rt_bench --rt --cycles $CYCLES" > "$OUT/qnx_fifo.run$r.json"
done
qssh "pidin info | head -3; uname -a" > "$OUT/qnx_env.txt"

echo "== Ubuntu guest"
lscp "$ROOT/build/linux_rt_bench" /root/rt_bench
for r in $(seq 1 "$REPEAT"); do
  lssh "/root/rt_bench --cycles $CYCLES" > "$OUT/linux_default.run$r.json"
  lssh "/root/rt_bench --rt --cycles $CYCLES" > "$OUT/linux_fifo.run$r.json"
done
lssh "uname -a; cat /sys/kernel/debug/sched/preempt 2>/dev/null; lscpu | head -15" > "$OUT/linux_env.txt"

echo "== bare-metal host (reference, default class only unless run as root)"
"$ROOT/build/linux_rt_bench" --cycles "$CYCLES" > "$OUT/host_default.run1.json"
if "$ROOT/build/linux_rt_bench" --rt --cycles 200 >/dev/null 2>&1; then
  "$ROOT/build/linux_rt_bench" --rt --cycles "$CYCLES" > "$OUT/host_fifo.run1.json"
fi

python3 "$ROOT/scripts/aggregate_bench.py" "$OUT" "$ROOT/verification/benchmarks.json"
