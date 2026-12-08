#!/usr/bin/env python3
"""PulseGuard-RT Host Operator Cockpit — Zero-dependency UDP-to-SSE bridge & Chaos API."""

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

# Matches pg_telemetry_pkt_t in include/pulseguard_proto.h
PKT_FMT = "<IIQQIIIIiiii10f"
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
    "rx_time": 0.0,
}
jitter_buckets = [0, 0, 0, 0, 0]  # <50, 50-150, 150-300, 300-600, >=600 us


def udp_listener():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", UDP_PORT))
    print(f"[cockpit] Listening for QNX io-sock UDP telemetry on 0.0.0.0:{UDP_PORT} (pkt={PKT_SIZE}B)")

    while True:
        data, _ = sock.recvfrom(1024)
        if len(data) < PKT_SIZE:
            continue
        fields = struct.unpack(PKT_FMT, data[:PKT_SIZE])
        if fields[0] != PG_TELEM_MAGIC:
            continue

        jit = fields[19]
        with state_lock:
            latest_pkt.update({
                "connected": True,
                "cycle_seq": fields[2],
                "ts_ns": fields[3],
                "safety_state": fields[4],
                "sto_active": fields[5],
                "active_fault": fields[6],
                "respawn_count": fields[7],
                "pid_sensor": fields[8],
                "pid_ctrl": fields[9],
                "pid_sidecar": fields[10],
                "pid_supervisor": fields[11],
                "angle_rad": round(fields[12], 4),
                "target_angle_rad": round(fields[13], 4),
                "vel_rad_s": round(fields[14], 4),
                "cmd_torque_nm": round(fields[15], 3),
                "measured_torque_nm": round(fields[16], 3),
                "torque_residual_nm": round(fields[17], 3),
                "ai_anomaly_score": round(fields[18], 3),
                "loop_jitter_us": round(jit, 1),
                "max_jitter_us": round(fields[20], 1),
                "last_recovery_ms": round(fields[21], 2),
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
        pass  # Keep terminal output clean

    def _send_json(self, obj, code=200):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/" or self.path == "/index.html":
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
                    payload = f"data: {json.dumps(snap)}\n\n".encode("utf-8")
                    self.wfile.write(payload)
                    self.wfile.flush()
                    time.sleep(0.04)  # 25 Hz UI update
            except (BrokenPipeError, ConnectionResetError):
                return

        if self.path == "/api/trace":
            def read_file(name, limit=80):
                p = os.path.join(VERIF_DIR, name)
                if not os.path.exists(p):
                    return "(not captured yet — run ./scripts/run_verification.sh)"
                with open(p, "r", errors="replace") as f:
                    lines = f.readlines()
                return "".join(lines[:limit])

            self._send_json({
                "traceprinter": read_file("traceprinter_highlights.txt", 80),
                "slog2": read_file("pg_slog2_dump.txt", 80),
                "sha256": read_file("SHA256SUMS.txt", 20),
            })
            return

        self.send_error(404)

    def do_POST(self):
        chaos_map = {
            "/api/chaos/kill": "/data/pulseguard/bin/fault_inject kill",
            "/api/chaos/hang": "/data/pulseguard/bin/fault_inject hang",
            "/api/chaos/storm": "/data/pulseguard/bin/fault_inject storm 4",
            "/api/chaos/wear": "/data/pulseguard/bin/fault_inject wear 0.90",
            "/api/chaos/drift": "/data/pulseguard/bin/fault_inject drift 0.95",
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
    t = threading.Thread(target=udp_listener, daemon=True)
    t.start()
    srv = ThreadingHTTPServer(("127.0.0.1", HTTP_PORT), CockpitHandler)
    print(f"[cockpit] Operator Cockpit live at http://127.0.0.1:{HTTP_PORT}")
    srv.serve_forever()
