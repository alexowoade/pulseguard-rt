#!/usr/bin/env python3
"""PulseGuard-RT Host Operator Cockpit — UDP-to-SSE bridge, 6-Scenario Chaos API & Signed Incident Reports."""

import hashlib
import json
import os
import socket
import struct
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
VERIF_DIR = os.path.join(ROOT_DIR, "verification")
INDEX_HTML = os.path.join(os.path.dirname(__file__), "index.html")

UDP_PORT = int(os.environ.get("PG_TELEM_PORT", "9001"))
HTTP_PORT = int(os.environ.get("PG_HTTP_PORT", "8088"))
SSH_PORT = os.environ.get("SSH_PORT", "2222")
TARGET = os.environ.get("TARGET", "root@127.0.0.1")

# Matches 104-byte pg_telemetry_pkt_t in include/pulseguard_proto.h
PKT_FMT = "<IIQQIIIIiiii10fII"
PKT_SIZE = struct.calcsize(PKT_FMT)
PG_TELEM_MAGIC = 0x50475254

state_lock = threading.Lock()
latest_pkt = {
    "connected": False,
    "cycle_seq": 0,
    "safety_state": 0,
    "sto_active": 0,
    "active_fault": 0,
    "respawn_count": 0,
    "pid_sensor": 0,
    "pid_ctrl": 0,
    "pid_sidecar": 0,
    "pid_supervisor": 0,
    "angle_rad": 0.0,
    "target_angle_rad": 0.0,
    "vel_rad_s": 0.0,
    "cmd_torque_nm": 0.0,
    "measured_torque_nm": 0.0,
    "torque_residual_nm": 0.0,
    "ai_anomaly_score": 0.0,
    "loop_jitter_us": 0.0,
    "max_jitter_us": 0.0,
    "last_recovery_ms": 0.0,
    "exploit_blocked": 0,
    "ai_storm_active": 0,
    "rx_time": 0.0,
}
jitter_buckets = [0, 0, 0, 0, 0]


def udp_listener():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", UDP_PORT))
    print(f"[cockpit] Listening for QNX io-sock UDP telemetry on 0.0.0.0:{UDP_PORT} (pkt={PKT_SIZE}B)")

    while True:
        data, _ = sock.recvfrom(1024)
        if len(data) < PKT_SIZE:
            continue
        f = struct.unpack(PKT_FMT, data[:PKT_SIZE])
        if f[0] != PG_TELEM_MAGIC:
            continue

        jit = f[19]
        with state_lock:
            latest_pkt.update({
                "connected": True,
                "cycle_seq": f[2],
                "ts_ns": f[3],
                "safety_state": f[4],
                "sto_active": f[5],
                "active_fault": f[6],
                "respawn_count": f[7],
                "pid_sensor": f[8],
                "pid_ctrl": f[9],
                "pid_sidecar": f[10],
                "pid_supervisor": f[11],
                "angle_rad": round(f[12], 4),
                "target_angle_rad": round(f[13], 4),
                "vel_rad_s": round(f[14], 4),
                "cmd_torque_nm": round(f[15], 3),
                "measured_torque_nm": round(f[16], 3),
                "torque_residual_nm": round(f[17], 3),
                "ai_anomaly_score": round(f[18], 3),
                "loop_jitter_us": round(jit, 1),
                "max_jitter_us": round(f[20], 1),
                "last_recovery_ms": round(f[21], 2),
                "exploit_blocked": f[22],
                "ai_storm_active": f[23],
                "rx_time": time.time(),
            })
            if jit < 50.0:
                jitter_buckets[0] += 1
            elif jit < 150.0:
                jitter_buckets[1] += 1
            elif jit < 300.0:
                jitter_buckets[2] += 1
            elif jit < 600.0:
                jitter_buckets[3] += 1
            else:
                jitter_buckets[4] += 1


def read_json(name):
    p = os.path.join(VERIF_DIR, name)
    if not os.path.exists(p):
        return None
    with open(p, "r", errors="replace") as f:
        return json.load(f)


def read_text(name, limit=120):
    p = os.path.join(VERIF_DIR, name)
    if not os.path.exists(p):
        return f"(missing {name} — run ./scripts/run_verification.sh)"
    with open(p, "r", errors="replace") as f:
        return "".join(f.readlines()[:limit])


def run_ssh(remote_cmd, timeout=5):
    res = subprocess.run(
        ["ssh", "-p", SSH_PORT, "-o", "ConnectTimeout=3", TARGET, remote_cmd],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return res.returncode, (res.stdout + res.stderr).strip()


class CockpitHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send_json(self, obj, code=200, filename=None):
        body = json.dumps(obj, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            with open(INDEX_HTML, "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            try:
                while True:
                    with state_lock:
                        snap = dict(latest_pkt)
                        snap["connected"] = (time.time() - snap["rx_time"]) < 1.5
                        snap["jitter_buckets"] = list(jitter_buckets)
                    self.wfile.write(f"data: {json.dumps(snap)}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    time.sleep(0.04)
            except (BrokenPipeError, ConnectionResetError):
                return

        if self.path == "/api/trace":
            self._send_json({
                "traceprinter": read_text("traceprinter_highlights.txt", 100),
                "slog2": read_text("pg_slog2_dump.txt", 100),
                "sha256": read_text("SHA256SUMS.txt", 30),
                "causal": read_json("causal_timeline.json"),
                "bench_linux": read_json("bench_linux.json"),
                "bench_qnx": read_json("bench_qnx.json"),
                "ml_metrics": read_json("ml_metrics.json"),
            })
            return

        if self.path == "/api/report":
            with state_lock:
                snap = dict(latest_pkt)
                snap["jitter_buckets"] = list(jitter_buckets)
            payload = {
                "product": "PulseGuard-RT (QNX 8.0 ISO/TS 15066 Safety Supervisor)",
                "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "live_telemetry_snapshot": snap,
                "causal_kernel_trace": read_json("causal_timeline.json"),
                "benchmark_linux": read_json("bench_linux.json"),
                "benchmark_qnx": read_json("bench_qnx.json"),
                "ml_model_metrics": read_json("ml_metrics.json"),
                "sha256_manifest": read_text("SHA256SUMS.txt", 30),
            }
            canonical = json.dumps(payload, sort_keys=True).encode("utf-8")
            signed = {
                "report_sha256": hashlib.sha256(canonical).hexdigest(),
                "payload": payload,
            }
            self._send_json(signed, filename="pulseguard_signed_incident_report.json")
            return

        self.send_error(404)

    def do_POST(self):
        chaos_map = {
            "/api/chaos/kill": "/data/pulseguard/bin/fault_inject kill",
            "/api/chaos/hang": "/data/pulseguard/bin/fault_inject hang",
            "/api/chaos/storm": "/data/pulseguard/bin/fault_inject storm 4",
            "/api/chaos/wear": "/data/pulseguard/bin/fault_inject wear 0.90",
            "/api/chaos/drift": "/data/pulseguard/bin/fault_inject drift 0.95",
            "/api/chaos/exploit": "/data/pulseguard/bin/fault_inject exploit",
            "/api/chaos/clear": "/data/pulseguard/bin/fault_inject clear",
            "/api/system/start": (
                "slay -f supervisor safety_ctrl sensor_rm anomaly_sidecar 2>/dev/null || true; "
                "nohup /data/pulseguard/bin/supervisor >/tmp/pg_cockpit.log 2>&1 </dev/null & "
                "sleep 1; echo started"
            ),
            "/api/system/stop": (
                "slay -f supervisor safety_ctrl sensor_rm anomaly_sidecar 2>/dev/null || true; echo stopped"
            ),
        }
        if self.path in chaos_map:
            try:
                rc, out = run_ssh(chaos_map[self.path])
                self._send_json({"ok": rc == 0, "output": out})
            except Exception as e:
                self._send_json({"ok": False, "output": str(e)}, code=500)
            return
        self.send_error(404)


if __name__ == "__main__":
    threading.Thread(target=udp_listener, daemon=True).start()
    srv = ThreadingHTTPServer(("127.0.0.1", HTTP_PORT), CockpitHandler)
    print(f"[cockpit] Operator Cockpit live at http://127.0.0.1:{HTTP_PORT}")
    srv.serve_forever()
