#!/usr/bin/env python3
"""Decode a PulseGuard-RT kernel trace (.kev) into causal chains.

Runs QNX's traceprinter on the host, keeps the PulseGuard TraceEvent user
events, and groups them into one chain per injected fault. Every time is
derived from the kernel's 64-bit ClockCycles() stamps.

It also re-measures the 1 kHz loop independently of the controller: the
period jitter of CYCLE_START events as stamped by the kernel.

usage: parse_causal_trace.py <trace.kev | trace.kev.gz>
writes verification/causal_timeline.json and verification/trace_highlights.txt
"""
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
VERIF = os.environ.get("PG_VERIFY_OUT", os.path.join(ROOT, "verification"))

EV = {
    100: "CYCLE_START", 102: "STO_ENGAGED", 103: "IPC_TIMEOUT", 104: "DRIVER_RESPAWN",
    105: "AI_ADVISORY", 106: "CPU_STORM", 107: "EXPLOIT_PROBE", 108: "DRIVE_WDT_STO",
    109: "CTRL_RECOVERED", 110: "DRIVE_REARMED", 111: "HANG_KILL", 112: "FORGED_REJECTED",
    113: "CTRL_RESPAWN", 114: "DEADLINE_MISS", 115: "FAULT_INJECTED", 116: "DRIVE_STO_ON",
    117: "CTRL_STALL_KILL", 118: "DRIVER_STUCK",
}
INJECT = {1: "driver_sigkill", 2: "driver_deadlock", 3: "controller_sigkill", 4: "cpu_storm",
          5: "bearing_wear", 6: "encoder_drift", 7: "containment", 8: "driver_runaway", 9: "controller_freeze"}
STO_REASON = {1: "STARTUP", 2: "DRIVER_CRASH", 3: "DRIVER_HANG", 4: "LIMIT", 5: "ENCODER"}

# traceprinter renders d0 as STR:"..." when its bytes happen to be printable
# (the string may itself contain quotes), so anchor on the hex fields.
RE_USR = re.compile(r"t:0x([0-9a-fA-F]+)\s+CPU:(\d+)\s+USREVENT\s*:EVENT:(\d+)\b.*,\s*d0:0x([0-9a-fA-F]+)\s+d1:0x([0-9a-fA-F]+)\s*$")
RE_CPS = re.compile(r"TRACE_CYCLES_PER_SEC\s*::\s*(\d+)")


def traceprinter(path):
    exe = shutil.which("traceprinter")
    if not exe:
        sys.exit("traceprinter not found: source ~/qnx800/qnxsdp-env.sh")
    tmp = None
    if path.endswith(".gz"):
        tmp = tempfile.NamedTemporaryFile(suffix=".kev", delete=False)
        with gzip.open(path, "rb") as src:
            shutil.copyfileobj(src, tmp)
        tmp.close()
        path = tmp.name
    proc = subprocess.Popen([exe, "-f", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            text=True, errors="replace")
    cps, total, events, unparsed = None, 0, [], 0
    for line in proc.stdout:
        total += 1
        if cps is None and "TRACE_CYCLES_PER_SEC" in line:
            m = RE_CPS.search(line)
            if m:
                cps = int(m.group(1))
        if "USREVENT" in line:
            m = RE_USR.search(line)
            if not m:
                unparsed += 1
            if m:
                events.append((int(m.group(1), 16), int(m.group(2)), int(m.group(3)),
                               int(m.group(4), 16), int(m.group(5), 16)))
    proc.wait()
    if tmp:
        os.unlink(tmp.name)
    if unparsed:
        sys.exit(f"{unparsed} USREVENT lines did not parse: refusing to report partial results")
    events.sort()
    return cps, total, events


def s32(v):
    return v - (1 << 32) if v >= (1 << 31) else v


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(VERIF, "pulseguard_faults.kev")
    cps, total, events = traceprinter(path)
    if not cps:
        sys.exit("no TRACE_CYCLES_PER_SEC in trace")
    if not events:
        sys.exit("no PulseGuard user events in trace")
    t0 = events[0][0]
    ms = lambda ts: (ts - t0) * 1000.0 / cps

    # Independent 1 kHz loop measurement from kernel timestamps
    cyc_ev = [(e[0], e[3]) for e in events if e[2] == 100]
    cyc = [c[0] for c in cyc_ev]
    # consecutive cycles of the same controller instance only (seq + 1); the
    # gap while a killed or frozen controller is replaced is not a period
    jit = sorted(abs((b[0] - a[0]) * 1e6 / cps - 1000.0) for a, b in zip(cyc_ev, cyc_ev[1:]) if b[1] == a[1] + 1)
    q = lambda p: round(jit[min(len(jit) - 1, int(p * (len(jit) - 1)))], 1) if jit else None
    loop = {"cycles": len(cyc), "period_jitter_us": {"p50": q(0.5), "p99": q(0.99), "p999": q(0.999),
                                                     "max": round(jit[-1], 1) if jit else None},
            "over_1000us": sum(1 for j in jit if j > 1000.0)}

    # Chains: one per FAULT_INJECTED marker, up to the next marker
    marks = [i for i, e in enumerate(events) if e[2] == 115]
    chains = []
    for n, i in enumerate(marks):
        end = marks[n + 1] if n + 1 < len(marks) else len(events)
        ts0, _, _, kind, pid = events[i]
        steps = []
        probes = []
        for ts, cpu, fid, d0, d1 in events[i + 1:end]:
            if fid in (100, 105):
                continue
            if fid == 107:
                probes.append({"probe": d0, "errno": s32(d1)})
                continue
            st = {"t_ms": round((ts - ts0) * 1000.0 / cps, 3), "event": EV.get(fid, str(fid)), "cpu": cpu,
                  "d0": d0, "d1": d1}
            if fid == 102:
                st["reason"] = STO_REASON.get(d1, str(d1))
            steps.append(st)
        first = lambda name: next((s["t_ms"] for s in steps if s["event"] == name), None)
        chain = {"scenario": INJECT.get(kind, str(kind)), "target_pid": pid, "t_abs_ms": round(ms(ts0), 3),
                 "steps": steps[:40]}
        if probes:
            chain["probes"] = probes
            chain["probes_blocked"] = sum(1 for p in probes if p["errno"] != 0)
        chain["inject_to_sto_decision_ms"] = first("STO_ENGAGED")
        off = [x for x in (first("DRIVE_STO_ON"), first("DRIVE_WDT_STO")) if x is not None]
        chain["inject_to_torque_off_ms"] = min(off) if off else None
        chain["inject_to_recovered_ms"] = first("CTRL_RECOVERED")
        stuck = first("DRIVER_STUCK")
        if stuck is not None:
            # the fault's real start: the driver's handler stopped answering
            dec = first("STO_ENGAGED")
            chain["stuck_to_sto_decision_ms"] = round(dec - stuck, 3) if dec is not None else None
            chain["stuck_to_torque_off_ms"] = round(first("DRIVE_STO_ON") - stuck, 3) if first("DRIVE_STO_ON") is not None else None
        chain["inject_to_respawn_ms"] = first("DRIVER_RESPAWN") if first("DRIVER_RESPAWN") is not None else first("CTRL_RESPAWN")
        chain["deadline_misses"] = sum(1 for s in steps if s["event"] == "DEADLINE_MISS")
        if chain["scenario"] == "cpu_storm":
            on = first("CPU_STORM")
            offs = [s["t_ms"] for s in steps if s["event"] == "CPU_STORM" and s["d1"] == 0]
            chain["storm_window_ms"] = [on, offs[0] if offs else None]
            if on is not None and offs:
                lo, hi = ts0 + on * cps / 1000.0, ts0 + offs[0] * cps / 1000.0
                c = [t for t in cyc if lo <= t <= hi]
                p = sorted(abs((b - a) * 1e6 / cps - 1000.0) for a, b in zip(c, c[1:]))
                chain["loop_during_storm"] = {"cycles": len(c), "max_jitter_us": round(p[-1], 1) if p else None,
                                              "p99_jitter_us": round(p[int(0.99 * (len(p) - 1))], 1) if p else None,
                                              "over_1000us": sum(1 for j in p if j > 1000.0)}
        chains.append(chain)

    out = {"kev": os.path.basename(path), "cycles_per_sec": cps, "decoded_lines": total,
           "pulseguard_events": len(events), "loop_from_kernel_timestamps": loop, "chains": chains}
    with open(os.path.join(VERIF, "causal_timeline.json"), "w") as f:
        json.dump(out, f, indent=2)

    lines = [f"QNX kernel trace {out['kev']}: {total} decoded lines, {len(events)} PulseGuard events, cps={cps}",
             f"1 kHz loop from kernel stamps: {loop['cycles']} cycles, period jitter p50 {loop['period_jitter_us']['p50']} us, "
             f"p99 {loop['period_jitter_us']['p99']} us, max {loop['period_jitter_us']['max']} us, >1 ms: {loop['over_1000us']}", ""]
    for c in chains:
        lines.append(f"[{c['scenario']}] target pid {c['target_pid']}  inject->torque off {c['inject_to_torque_off_ms']} ms  "
                     f"inject->recovered {c['inject_to_recovered_ms']} ms")
        for s in c["steps"][:12]:
            extra = f" reason={s['reason']}" if "reason" in s else ""
            lines.append(f"    +{s['t_ms']:9.3f} ms  cpu{s['cpu']}  {s['event']:<16} d0={s['d0']} d1={s['d1']}{extra}")
        if "probes" in c:
            lines.append(f"    {c['probes_blocked']}/{len(c['probes'])} containment probes refused by the kernel or a server")
        if "loop_during_storm" in c:
            lines.append(f"    loop during storm: {c['loop_during_storm']}")
        lines.append("")
    with open(os.path.join(VERIF, "trace_highlights.txt"), "w") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
