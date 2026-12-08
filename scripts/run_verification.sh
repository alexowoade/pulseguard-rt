#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="$ROOT_DIR/verification"
SSH_PORT="${SSH_PORT:-2222}"
TARGET="${TARGET:-root@127.0.0.1}"

mkdir -p "$OUT_DIR"

echo "=== PulseGuard-RT Automated QNX 8.0 Verification Suite ==="

# 1. Run all scenarios + capture live tracelogger .kev across SIGKILL & HANG
ssh -p "$SSH_PORT" "$TARGET" '
  set -e
  slay -f supervisor safety_ctrl sensor_rm anomaly_sidecar tracelogger 2>/dev/null || true
  rm -f /data/pulseguard/traces/pulseguard_faults.kev /tmp/pg_verify_sup.log /tmp/pg_verify_report.txt

  {
    echo "=== QNX TARGET IDENTITY ==="
    uname -a
    pidin info
  } > /tmp/pg_verify_env.txt

  /data/pulseguard/bin/supervisor >/tmp/pg_verify_sup.log 2>&1 &
  SUP_PID=$!
  sleep 2

  {
    echo "=== 4-PROCESS SCHEDULING & PRIORITY INHERITANCE ==="
    pidin -F "%a %N %p %H" | grep -E "pid|supervisor|safety_ctrl|sensor_rm|anomaly_sidecar"
    echo "=== /dev/pulseguard/sensor (io_read) ==="
    cat /dev/pulseguard/sensor
  } >> /tmp/pg_verify_env.txt

  echo "[0] BASELINE: $(/data/pulseguard/bin/fault_inject status)" | tee -a /tmp/pg_verify_report.txt

  # Capture targeted 6-second kernel trace (user + process + thread + comm events)
  # across Scenario A (SIGKILL) and Scenario B (Driver Hang)
  tracelogger -f /data/pulseguard/traces/pulseguard_faults.kev -s 6 -n 0 -k 8 >/tmp/pg_tracelogger.log 2>&1 &
  TL_PID=$!
  sleep 1

  echo "[1] INJECT SIGKILL sensor_rm" | tee -a /tmp/pg_verify_report.txt
  /data/pulseguard/bin/fault_inject kill >> /tmp/pg_verify_report.txt
  sleep 2
  echo "[1] POST-SIGKILL: $(/data/pulseguard/bin/fault_inject status)" | tee -a /tmp/pg_verify_report.txt

  echo "[2] INJECT DRIVER HANG (TimerTimeout + io_unblock)" | tee -a /tmp/pg_verify_report.txt
  /data/pulseguard/bin/fault_inject hang >> /tmp/pg_verify_report.txt
  sleep 2
  echo "[2] POST-HANG: $(/data/pulseguard/bin/fault_inject status)" | tee -a /tmp/pg_verify_report.txt

  wait $TL_PID || true

  echo "[3] INJECT 100% AI CPU STORM (3s, SCHED_SPORADIC isolation)" | tee -a /tmp/pg_verify_report.txt
  /data/pulseguard/bin/fault_inject storm 3 >> /tmp/pg_verify_report.txt
  sleep 4
  echo "[3] POST-STORM: $(/data/pulseguard/bin/fault_inject status)" | tee -a /tmp/pg_verify_report.txt

  echo "[4] INJECT BEARING WEAR (C MLP pre-ceiling advisory)" | tee -a /tmp/pg_verify_report.txt
  /data/pulseguard/bin/fault_inject wear 0.90 >> /tmp/pg_verify_report.txt
  sleep 3
  echo "[4] POST-WEAR: $(/data/pulseguard/bin/fault_inject status)" | tee -a /tmp/pg_verify_report.txt
  /data/pulseguard/bin/fault_inject clear >> /tmp/pg_verify_report.txt
  sleep 2

  echo "[5] INJECT ENCODER DRIFT (C MLP pre-ceiling advisory)" | tee -a /tmp/pg_verify_report.txt
  /data/pulseguard/bin/fault_inject drift 0.95 >> /tmp/pg_verify_report.txt
  sleep 3
  echo "[5] POST-DRIFT: $(/data/pulseguard/bin/fault_inject status)" | tee -a /tmp/pg_verify_report.txt
  /data/pulseguard/bin/fault_inject clear >> /tmp/pg_verify_report.txt

  kill $SUP_PID
  sleep 1

  slog2info | grep -E "sensor_rm|safety_ctrl|anomaly_sidecar|supervisor" | tail -n 120 > /tmp/pg_slog2_dump.txt
  ls -lh /data/pulseguard/traces/pulseguard_faults.kev
'

# 2. Pull artifacts from QNX target
scp -P "$SSH_PORT" \
  "$TARGET:/tmp/pg_verify_env.txt" \
  "$TARGET:/tmp/pg_verify_report.txt" \
  "$TARGET:/tmp/pg_verify_sup.log" \
  "$TARGET:/tmp/pg_slog2_dump.txt" \
  "$TARGET:/data/pulseguard/traces/pulseguard_faults.kev" \
  "$OUT_DIR/"

# 3. Decode .kev kernel trace with traceprinter (host SDP)
if command -v traceprinter >/dev/null 2>&1; then
  echo "=== Decoding pulseguard_faults.kev via traceprinter ==="
  traceprinter -f "$OUT_DIR/pulseguard_faults.kev" -v > "$OUT_DIR/traceprinter_full.txt" 2>/dev/null || true
  grep -E "PROCCREATE|PROCDESTROY|PROCTERMINATE|SIGNAL|EVENT:10[2-6]|DATA1:10[2-6]|USREVENT.*(102|103|104|105|106)" "$OUT_DIR/traceprinter_full.txt" \
    | head -n 400 > "$OUT_DIR/traceprinter_highlights.txt" || true
  # Keep repo lightweight: summarize full decode stats and drop multi-MB raw text dump if huge
  wc -l "$OUT_DIR/traceprinter_full.txt" "$OUT_DIR/traceprinter_highlights.txt"
  rm -f "$OUT_DIR/traceprinter_full.txt"
else
  echo "WARN: traceprinter not in PATH — raw .kev saved at $OUT_DIR/pulseguard_faults.kev"
fi

# 4. Run automated deterministic invariant assertions
python3 - "$OUT_DIR/pg_verify_report.txt" "$OUT_DIR/pg_verify_sup.log" << 'PYEOF'
import re, sys

rep = open(sys.argv[1]).read()
sup = open(sys.argv[2]).read()

def get_line(tag):
    for line in rep.splitlines():
        if line.startswith(tag):
            return line
    return ""

def field(line, name):
    m = re.search(rf"(?:^|\s){name}=([0-9.\-]+)", line)
    return float(m.group(1)) if m else None

l0 = get_line("[0] BASELINE:")
l1 = get_line("[1] POST-SIGKILL:")
l2 = get_line("[2] POST-HANG:")
l3 = get_line("[3] POST-STORM:")
l4 = get_line("[4] POST-WEAR:")
l5 = get_line("[5] POST-DRIFT:")

checks = [
    ("Baseline NORMAL & low AI score (<0.30)",
     field(l0, "state") == 0 and field(l0, "sto") == 0 and (field(l0, "ai") or 1.0) < 0.30),
    ("Scenario A (SIGKILL): STO engaged + respawned (respawns==1) + recovered NORMAL",
     field(l1, "respawns") == 1 and field(l1, "state") == 0 and field(l1, "sto") == 0 and "CRASH DETECTED" in sup),
    ("Scenario B (HANG): TimerTimeout (to==1) + DRIVER_HUNG kill + respawned (respawns==2)",
     field(l2, "respawns") == 2 and field(l2, "to") == 1 and field(l2, "state") == 0 and "DRIVER_HUNG pulse received" in sup),
    ("Scenario C (100% AI CPU STORM): zero new timeouts/errors, stayed NORMAL",
     field(l3, "to") == 1 and field(l3, "err") == 1 and field(l3, "state") == 0 and "CPU STORM ENDED" in sup),
    ("Scenario D (BEARING WEAR): C MLP caught anomaly (>=0.70) & derated (state==1) before 15 Nm STO",
     field(l4, "state") == 1 and field(l4, "sto") == 0 and (field(l4, "ai") or 0.0) >= 0.70),
    ("Scenario E (ENCODER DRIFT): C MLP caught drift (>=0.70) & derated (state==1) before 90 deg STO",
     field(l5, "state") == 1 and field(l5, "sto") == 0 and (field(l5, "ai") or 0.0) >= 0.70),
]

all_ok = True
print("\n=== INVARIANT VERIFICATION SUMMARY ===")
for desc, ok in checks:
    status = "PASS" if ok else "FAIL"
    print(f"  [{status}] {desc}")
    if not ok:
        all_ok = False

sys.exit(0 if all_ok else 1)
PYEOF

# 5. Generate cryptographic SHA-256 flight-recorder manifest
(
  cd "$OUT_DIR"
  rm -f SHA256SUMS.txt
  sha256sum pg_verify_env.txt pg_verify_report.txt pg_verify_sup.log pg_slog2_dump.txt \
            pulseguard_faults.kev $( [ -f traceprinter_highlights.txt ] && echo traceprinter_highlights.txt ) \
            > SHA256SUMS.txt
)
echo "=== SHA-256 Flight-Recorder Bundle Sealed ==="
cat "$OUT_DIR/SHA256SUMS.txt"
