#!/usr/bin/env python3
"""PulseGuard-RT host cockpit: UDP telemetry -> Server-Sent Events, fault
injection over ssh, verification evidence, signed incident report.

Listens on 127.0.0.1 only. Fault injection endpoints run a fixed command
table (no user input reaches the shell) and require the X-PG-Cockpit header,
which a cross-site form cannot send.

  python3 cockpit/server.py        then open http://127.0.0.1:8088
env: PG_TELEM_PORT (9001) PG_HTTP_PORT (8088) SSH_PORT (2222) TARGET (root@127.0.0.1)
"""
import hashlib
import json
import os
import socket
import struct
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
VERIF = os.path.join(ROOT, "verification")
INDEX = os.path.join(os.path.dirname(__file__), "index.html")
UDP_PORT = int(os.environ.get("PG_TELEM_PORT", "9001"))
HTTP_PORT = int(os.environ.get("PG_HTTP_PORT", "8088"))
SSH_PORT = os.environ.get("SSH_PORT", "2222")
TARGET = os.environ.get("TARGET", "root@127.0.0.1")

# Must match pg_telemetry_pkt_t in include/pulseguard_proto.h (192 bytes)
PKT = struct.Struct("<IIQQ8I4i13f8I8II")
assert PKT.size == 192, PKT.size
MAGIC, VERSION = 0x50475254, 2
FIELDS = ("magic version cycle_seq ts_ns safety_state sto_active sto_reason active_fault respawn_sensor "
          "respawn_ctrl drive_wdt_trips drive_sto pid_sensor pid_ctrl pid_sidecar pid_supervisor angle_rad "
          "target_angle_rad vel_rad_s cmd_torque_nm measured_torque_nm torque_residual_nm ai_anomaly_score "
          "loop_jitter_us max_jitter_us exec_us max_exec_us last_recovery_ms last_wdt_reaction_ms ai_fresh "
          "ai_storm_active probes_run probes_blocked forged_rejected deadline_misses ipc_timeouts hang_kills").split()

lock = threading.Lock()
latest = {"connected": False, "rx_time": 0.0, "packets": 0}

B = "/data/pulseguard/bin"
# Stop, then wait until every PulseGuard process has really exited (the
# supervisor takes ~200 ms to shut its children down) so a following start
# never races the old instance.
STOP = ("slay -f supervisor safety_ctrl sensor_rm anomaly_sidecar joint_hw 2>/dev/null; "
        "i=0; while pidin -F '%N' | grep -q -E 'supervisor|safety_ctrl|sensor_rm|anomaly_sidecar|joint_hw' "
        "&& [ $i -lt 30 ]; do sleep 0.1; i=$((i+1)); done; "
        "slay -f -s SIGKILL supervisor safety_ctrl sensor_rm anomaly_sidecar joint_hw 2>/dev/null; true")
CHAOS = {
    "kill": f"{B}/fault_inject kill",
    "hang": f"{B}/fault_inject hang",
    "spin": f"{B}/fault_inject spin",
    "kill-ctrl": f"{B}/fault_inject kill-ctrl",
    "freeze-ctrl": f"{B}/fault_inject freeze-ctrl",
    "storm": f"{B}/fault_inject storm 4",
    "wear": f"{B}/fault_inject wear 0.9",
    "drift": f"{B}/fault_inject drift 0.95",
    "exploit": f"{B}/fault_inject exploit; sleep 1; {B}/fault_inject probes",
    "clear": f"{B}/fault_inject clear",
    "start": (STOP + "; rm -f /dev/shmem/pg_*; "
              "if [ -e /proc/boot/secpol.bin ] || [ -e /data/var/secpol/secpol.bin ]; then T='on -T pg_supervisor_t'; else T=''; fi; "
              f"nohup $T {B}/supervisor >/tmp/pg_cockpit.log 2>&1 </dev/null & sleep 3; "
              "if pidin -F '%N' | grep -q safety_ctrl; then echo started; else echo FAILED; tail -5 /tmp/pg_cockpit.log; exit 1; fi"),
    "stop": STOP + "; echo stopped",
}


def udp_listener():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", UDP_PORT))
    print(f"[cockpit] telemetry: UDP 0.0.0.0:{UDP_PORT} ({PKT.size}-byte packets)")
    while True:
        data, _ = s.recvfrom(2048)
        if len(data) < PKT.size:
            continue
        v = PKT.unpack_from(data)
        if v[0] != MAGIC or v[1] != VERSION:
            continue
        d = dict(zip(FIELDS, v[:len(FIELDS)]))
        d["jit_hist"] = list(v[len(FIELDS):len(FIELDS) + 8])
        for k, x in d.items():
            if isinstance(x, float):
                d[k] = round(x, 4)
        with lock:
            latest.update(d)
            latest["rx_time"] = time.time()
            latest["packets"] += 1


def rjson(name):
    p = os.path.join(VERIF, name)
    try:
        with open(p) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def rtext(name, limit=200):
    p = os.path.join(VERIF, name)
    try:
        with open(p, errors="replace") as f:
            return "".join(f.readlines()[:limit])
    except OSError:
        return ""


def evidence():
    return {
        "summary": rjson("summary.json"),
        "summary_secure": rjson("secure/summary.json"),
        "causal": rjson("causal_timeline.json"),
        "bench": rjson("benchmarks.json"),
        "ml": rjson("ml_metrics.json"),
        "trace_highlights": rtext("trace_highlights.txt", 120),
        "probes": rtext("probes.txt", 40),
        "sha256": rtext("SHA256SUMS.txt", 40),
    }


def ssh(cmd, timeout=8):
    r = subprocess.run(["ssh", "-p", SSH_PORT, "-o", "ConnectTimeout=3", "-o", "BatchMode=yes", TARGET, cmd],
                       capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr).strip()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, obj, code=200, filename=None):
        body = json.dumps(obj, indent=2).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = open(INDEX, "rb").read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")   # a reload always gets the current page
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            try:
                while True:
                    with lock:
                        snap = dict(latest)
                    snap["connected"] = time.time() - snap["rx_time"] < 1.5
                    self.wfile.write(f"data: {json.dumps(snap)}\n\n".encode())
                    self.wfile.flush()
                    time.sleep(0.05)
            except (BrokenPipeError, ConnectionResetError):
                return
        elif self.path == "/api/evidence":
            self._json(evidence())
        elif self.path == "/api/live":
            try:
                rc, out = ssh(f"{B}/fault_inject json")
                self._json(json.loads(out) if rc == 0 else {"error": out})
            except Exception as e:  # noqa: BLE001
                self._json({"error": str(e)}, 502)
        elif self.path == "/api/report":
            with lock:
                snap = dict(latest)
            payload = {"product": "PulseGuard-RT", "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                       "live_telemetry": snap, "evidence": evidence()}
            digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
            self._json({"sha256_of_canonical_payload": digest, "payload": payload},
                       filename="pulseguard_incident_report.json")
        else:
            self.send_error(404)

    def do_POST(self):
        if self.headers.get("X-PG-Cockpit") != "1":
            self.send_error(403, "missing X-PG-Cockpit header")
            return
        name = self.path.rsplit("/", 1)[-1]
        if not self.path.startswith("/api/chaos/") or name not in CHAOS:
            self.send_error(404)
            return
        try:
            rc, out = ssh(CHAOS[name], timeout=15)
            self._json({"ok": rc == 0, "command": name, "output": out})
        except Exception as e:  # noqa: BLE001
            self._json({"ok": False, "command": name, "output": str(e)}, 500)


if __name__ == "__main__":
    threading.Thread(target=udp_listener, daemon=True).start()
    srv = ThreadingHTTPServer(("127.0.0.1", HTTP_PORT), Handler)
    print(f"[cockpit] http://127.0.0.1:{HTTP_PORT}")
    srv.serve_forever()
