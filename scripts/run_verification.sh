#!/usr/bin/env bash
# PulseGuard-RT end-to-end verification on a live QNX 8.0 target.
#
# 1. Starts the system, records identity, uids, priorities, permissions.
# 2. Records a kernel trace (tracelogger) while injecting: driver SIGKILL,
#    driver deadlock, runaway driver, controller SIGKILL, controller freeze,
#    containment probes, AI CPU storm.
# 3. Injects bearing wear and encoder drift (AI advisory path).
# 4. Copies everything back, decodes the trace, checks every invariant from
#    recorded data, and seals the bundle with SHA-256.
#
# usage: scripts/run_verification.sh            (SSH_PORT / TARGET override the target)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${PG_VERIFY_OUT:-$ROOT_DIR/verification}"
SSH_PORT="${SSH_PORT:-2222}"
TARGET="${TARGET:-root@127.0.0.1}"
SSH=(ssh -p "$SSH_PORT" -o ConnectTimeout=5 "$TARGET")

mkdir -p "$OUT_DIR"
echo "=== PulseGuard-RT verification on $TARGET:$SSH_PORT ==="

"${SSH[@]}" 'sh -s' <<'TARGET_SCRIPT'
set -e
B=/data/pulseguard/bin
F=$B/fault_inject
T=/data/pulseguard/traces
mkdir -p $T
slay -f supervisor safety_ctrl sensor_rm anomaly_sidecar joint_hw tracelogger 2>/dev/null || true
sleep 1
rm -f /dev/shmem/pg_* $T/pulseguard_faults.kev /tmp/pgv_*

snap() {   # snap <scenario> : append one JSON line with the full system state
  echo "{\"scenario\":\"$1\",\"t\":\"$(date +%s)\",\"state\":$($F json)}" >> /tmp/pgv_snapshots.jsonl
}

{
  echo "=== QNX TARGET ==="
  uname -a
  pidin info
  echo "=== PROCNTO ==="
  pidin -p 1 arg | tail -1
  echo "=== SECURITY POLICY ==="
  if [ -e /proc/boot/secpol.bin ] || [ -e /data/var/secpol/secpol.bin ]; then
    ls -l /proc/boot/secpol.bin /data/var/secpol/secpol.bin 2>/dev/null || true
    if [ -e /dev/secpolgenerate ]; then echo "mode: develop (secpolgenerate running)"; else echo "mode: secure (no secpolgenerate)"; fi
  else
    echo "no policy file"
  fi
} > /tmp/pgv_env.txt 2>&1

if [ -e /data/var/secpol/secpol.bin ] || [ -e /proc/boot/secpol.bin ]; then SUPSTART="on -T pg_supervisor_t"; else SUPSTART=""; fi
nohup $SUPSTART $B/supervisor > /tmp/pgv_sup.log 2>&1 < /dev/null &
sleep 3

{
  echo "=== PROCESSES: uid / euid / priority / policy per thread ==="
  pidin -F "%a %b %N %p %U %W %J" | grep -E " pid|supervisor|joint_hw|sensor_rm|safety_ctrl|anomaly_sidecar"
  echo "=== DEVICE NODE ==="
  ls -l /dev/pulseguard/
  echo "=== SHARED OBJECTS ==="
  ls -l /dev/shmem/ | grep pg_
  echo "=== DRIVER (cat /dev/pulseguard/sensor as root) ==="
  cat /dev/pulseguard/sensor
} >> /tmp/pgv_env.txt 2>&1

snap baseline

# ---------------- traced window ----------------
tracelogger -f $T/pulseguard_faults.kev -s 18 -n 0 -k 32 > /tmp/pgv_tracelogger.log 2>&1 &
TL=$!
sleep 1

$F kill            >> /tmp/pgv_inject.log; sleep 2; snap driver_sigkill
$F hang            >> /tmp/pgv_inject.log; sleep 2; snap driver_deadlock
$F spin            >> /tmp/pgv_inject.log; sleep 2; snap driver_runaway
$F kill-ctrl       >> /tmp/pgv_inject.log; sleep 2; snap controller_sigkill
$F freeze-ctrl     >> /tmp/pgv_inject.log; sleep 2; snap controller_freeze
$F exploit         >> /tmp/pgv_inject.log; sleep 1; snap containment
snap pre_storm
$F storm 3         >> /tmp/pgv_inject.log; sleep 4; snap cpu_storm
wait $TL || true

# ---------------- AI advisory path ----------------
$F wear 0.9        >> /tmp/pgv_inject.log; sleep 3; snap bearing_wear
$F clear           >> /tmp/pgv_inject.log; sleep 3; snap wear_cleared
$F drift 0.95      >> /tmp/pgv_inject.log; sleep 3; snap encoder_drift
$F clear           >> /tmp/pgv_inject.log; sleep 3; snap drift_cleared
$F probes > /tmp/pgv_probes.txt

slay -s SIGTERM supervisor || true; sleep 1
slog2info | grep -E "pg_|sensor_rm|safety_ctrl|anomaly_sidecar|supervisor|joint_hw" > /tmp/pgv_slog2.txt || true
ls -l $T/pulseguard_faults.kev
TARGET_SCRIPT

for f in pgv_env.txt pgv_sup.log pgv_slog2.txt pgv_snapshots.jsonl pgv_probes.txt pgv_inject.log; do
  scp -q -P "$SSH_PORT" "$TARGET:/tmp/$f" "$OUT_DIR/${f#pgv_}"
done
scp -q -P "$SSH_PORT" "$TARGET:/data/pulseguard/traces/pulseguard_faults.kev" "$OUT_DIR/pulseguard_faults.kev"

if [ -s "$OUT_DIR/pulseguard_faults.kev" ]; then
  echo "=== Decoding kernel trace ==="
  PG_VERIFY_OUT="$OUT_DIR" python3 "$ROOT_DIR/scripts/parse_causal_trace.py" "$OUT_DIR/pulseguard_faults.kev"
else
  # In --secpol=develop images secpolgenerate owns the trace facility and
  # tracelogger records nothing; the checks then use the system's counters.
  echo "=== No kernel trace recorded (trace facility in use by secpolgenerate) ==="
  rm -f "$OUT_DIR/pulseguard_faults.kev" "$OUT_DIR/causal_timeline.json" "$OUT_DIR/trace_highlights.txt"
fi

echo "=== Checking invariants ==="
RC=0
PG_VERIFY_OUT="$OUT_DIR" python3 "$ROOT_DIR/scripts/check_invariants.py" || RC=$?

[ -f "$OUT_DIR/pulseguard_faults.kev" ] && gzip -9 -f "$OUT_DIR/pulseguard_faults.kev"
(
  cd "$OUT_DIR"
  find . -maxdepth 1 -type f ! -name SHA256SUMS.txt \( -name '*.txt' -o -name '*.log' -o -name '*.json' -o -name '*.jsonl' -o -name '*.kev.gz' \) \
    | sed 's|^\./||' | sort | xargs sha256sum > SHA256SUMS.txt
)
echo "=== Bundle sealed: verification/SHA256SUMS.txt ==="
exit $RC
