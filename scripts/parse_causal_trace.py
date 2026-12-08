#!/usr/bin/env python3
"""Decode globally sorted 64-bit ClockCycles() causal chains from QNX .kev via traceprinter."""

import json
import os
import re
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
VERIF = os.path.join(ROOT, "verification")
KEV_PATH = os.path.join(VERIF, "pulseguard_faults.kev")
OUT_JSON = os.path.join(VERIF, "causal_timeline.json")
OUT_TXT = os.path.join(VERIF, "traceprinter_highlights.txt")

EVENT_NAMES = {
    100: "CYCLE_START",
    101: "IPC_COMPLETE",
    102: "STO_ENGAGED",
    103: "IPC_TIMEOUT",
    104: "DRIVER_RESPAWN",
    105: "AI_ADVISORY",
    106: "CPU_STORM",
    107: "EXPLOIT_BLOCKED",
}

RE_LINE = re.compile(
    r"t:0x([0-9a-fA-F]+)\s+CPU:(\d+)\s+USREVENT\s+:EVENT:(\d+)\s*,\s*d0:0x([0-9a-fA-F]+)\s+d1:0x([0-9a-fA-F]+)"
)
RE_CPS = re.compile(r"TRACE_CYCLES_PER_SEC\s*::\s*(\d+)")


def main():
    if not os.path.exists(KEV_PATH):
        print(f"ERROR: {KEV_PATH} not found", file=sys.stderr)
        sys.exit(1)

    proc = subprocess.Popen(
        ["traceprinter", "-f", KEV_PATH],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        errors="replace",
    )

    cps = None
    total_lines = 0
    cycle_count = 0
    events = []
    raw_lines = []

    for line in proc.stdout:
        total_lines += 1
        if cps is None and "TRACE_CYCLES_PER_SEC" in line:
            m_cps = RE_CPS.search(line)
            if m_cps:
                cps = int(m_cps.group(1))
        if "USREVENT" not in line:
            continue
        m = RE_LINE.search(line)
        if not m:
            continue
        ts = int(m.group(1), 16)
        cpu = int(m.group(2))
        func = int(m.group(3))
        d0 = int(m.group(4), 16)
        d1 = int(m.group(5), 16)
        if func == 100:
            cycle_count += 1
            continue
        if func in (102, 103, 104, 105, 106, 107):
            events.append({
                "ts": ts,
                "cpu": cpu,
                "func": func,
                "name": EVENT_NAMES[func],
                "d0": d0,
                "d1": d1,
            })
            raw_lines.append(line.strip())

    proc.wait()
    if not cps:
        cps = 2195051118

    t0 = events[0]["ts"] if events else 0
    timeline = []
    chains = []
    cur = None

    for ev in events:
        rel_ms = ((ev["ts"] - t0) * 1000.0) / float(cps)
        timeline.append({
            "t_rel_ms": round(rel_ms, 3),
            "cpu": ev["cpu"],
            "func": ev["func"],
            "event": ev["name"],
            "d0": ev["d0"],
            "d1": ev["d1"],
            "ts_hex": hex(ev["ts"]),
        })

        if ev["func"] == 107:
            chains.append({
                "kind": "ROGUE_AI_EXPLOIT_BLOCKED",
                "t_start_ms": round(rel_ms, 3),
                "steps": [{"delta_ms": 0.0, "event": "EXPLOIT_BLOCKED", "d0": ev["d0"], "d1": ev["d1"]}],
                "recovery_ms": 0.0,
            })
            continue

        if ev["func"] in (102, 103):
            if cur is None or (rel_ms - cur["t_start_ms"]) > 50.0:
                cur = {
                    "kind": "DRIVER_HANG_TIMEOUT" if ev["func"] == 103 else "DRIVER_CRASH_SIGKILL",
                    "t_start_ms": round(rel_ms, 3),
                    "steps": [{"delta_ms": 0.0, "event": ev["name"], "d0": ev["d0"], "d1": ev["d1"]}],
                    "recovery_ms": None,
                }
                chains.append(cur)
            else:
                if ev["func"] == 103:
                    cur["kind"] = "DRIVER_HANG_TIMEOUT"
                cur["steps"].append({
                    "delta_ms": round(rel_ms - cur["t_start_ms"], 3),
                    "event": ev["name"],
                    "d0": ev["d0"],
                    "d1": ev["d1"],
                })
        elif ev["func"] == 104 and cur is not None:
            dt_ms = round(rel_ms - cur["t_start_ms"], 3)
            cur["steps"].append({
                "delta_ms": dt_ms,
                "event": ev["name"],
                "d0": ev["d0"],
                "d1": ev["d1"],
            })
            # Final respawn marker carries new driver PID and recovery cycle/ms code (d1 != 1 and d1 != 999)
            if ev["d1"] not in (1, 999):
                cur["recovery_ms"] = dt_ms
                cur = None

    summary = {
        "kev_file": "verification/pulseguard_faults.kev",
        "cycles_per_sec": cps,
        "total_decoded_events": total_lines,
        "heartbeat_1khz_events": cycle_count,
        "fault_milestone_events": len(timeline),
        "causal_chains": chains,
        "events": timeline,
    }

    with open(OUT_JSON, "w") as f:
        json.dump(summary, f, indent=2)

    txt = [
        f"=== QNX 8.0 Causal Kernel Trace Summary (cps={cps}, total_events={total_lines}, 1kHz_ticks={cycle_count}) ===",
    ]
    for idx, ch in enumerate(chains, 1):
        seq = " -> ".join(f"+{st['delta_ms']:.3f}ms {st['event']}(d0={st['d0']},d1={st['d1']})" for st in ch["steps"])
        txt.append(f"[CHAIN {idx}] {ch['kind']}: {seq}")
    txt.append("")
    txt.append("=== Raw Globally-Sorted USREVENT Markers (traceprinter) ===")
    txt.extend(raw_lines)

    with open(OUT_TXT, "w") as f:
        f.write("\n".join(txt) + "\n")

    print("\n".join(txt))


if __name__ == "__main__":
    main()
