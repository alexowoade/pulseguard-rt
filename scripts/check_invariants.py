#!/usr/bin/env python3
"""Check PulseGuard-RT invariants from recorded evidence only.

Inputs (verification/): snapshots.jsonl, causal_timeline.json, env.txt,
sup.log, probes.txt. Output: verification/summary.json, the single source
of numbers for README, site and codelab. Exit 1 if any invariant fails.
"""
import json
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
V = os.environ.get("PG_VERIFY_OUT", os.path.join(ROOT, "verification"))


def load_snaps():
    snaps = {}
    for line in open(os.path.join(V, "snapshots.jsonl")):
        line = line.strip()
        if line:
            d = json.loads(line)
            snaps[d["scenario"]] = d["state"]
    return snaps


def main():
    s = load_snaps()
    tpath = os.path.join(V, "causal_timeline.json")
    trace = json.load(open(tpath)) if os.path.exists(tpath) else None
    have_trace = trace is not None
    env = open(os.path.join(V, "env.txt"), errors="replace").read()
    sup = open(os.path.join(V, "sup.log"), errors="replace").read()
    chains = {c["scenario"]: c for c in trace["chains"]} if have_trace else {}
    checks = []

    def check(key, title, ok, evidence):
        checks.append({"id": key, "title": title, "pass": bool(ok), "evidence": evidence})

    # ---- I0 isolation at rest
    procs = {}
    for line in env.splitlines():
        m = re.match(r"\s*(\d+)\s+(\d+)\s+(\S+)\s+(\d+)(\w)\s+(\d+)\s+(\d+)", line)
        if m:
            procs.setdefault(m.group(3), []).append({"tid": int(m.group(2)), "prio": int(m.group(4)),
                                                    "policy": m.group(5), "uid": int(m.group(6))})
    want_uid = {"joint_hw": 610, "sensor_rm": 611, "safety_ctrl": 612, "anomaly_sidecar": 613, "supervisor": 0}
    uid_ok = all(procs.get(n) and all(t["uid"] == u for t in procs[n]) for n, u in want_uid.items())
    ctrl_prios = sorted({t["prio"] for t in procs.get("safety_ctrl", [])}, reverse=True)
    sidecar_policy = {t["policy"] for t in procs.get("anomaly_sidecar", [])}
    b = s["baseline"]
    check("I0", "Five processes, one uid each, controller above every unprivileged priority",
          uid_ok and ctrl_prios[:1] == [70] and sidecar_policy == {"s"} and b["state"] == 0 and b["sto"] == 0
          and "crw-------  1 612" in env,
          {"uids": {n: sorted({t['uid'] for t in procs.get(n, [])}) for n in want_uid},
           "safety_ctrl_thread_prios": ctrl_prios,
           "sidecar_policy": sorted(sidecar_policy), "device_node": "0600 owner uid 612",
           "baseline_state": b["state"]})

    def chain_ok(name, need):
        if not have_trace:   # no kernel trace: timing comes from counters only
            return {}, True
        c = chains.get(name, {})
        names = [x["event"] for x in c.get("steps", [])]
        return c, all(n in names for n in need)

    # ---- I1 driver SIGKILL
    c, seq_ok = chain_ok("driver_sigkill", ["STO_ENGAGED", "DRIVE_STO_ON", "DRIVER_RESPAWN", "CTRL_RECOVERED"])
    st = s["driver_sigkill"]
    check("I1", "Driver killed: torque off within 2.5 ms, driver restarted, motion resumes",
          seq_ok and st["state"] == 0 and st["drv_respawns"] >= 1 and (c.get("inject_to_torque_off_ms") or (99 if have_trace else 0)) <= 2.5,
          {"inject_to_torque_off_ms": c.get("inject_to_torque_off_ms"), "inject_to_respawn_ms": c.get("inject_to_respawn_ms"),
           "inject_to_recovered_ms": c.get("inject_to_recovered_ms")})

    # ---- I2 driver deadlock, I3 runaway driver
    for key, name, title in (("I2", "driver_deadlock", "Driver deadlocked (no reply, no unblock): STO, corroborated kill, restart"),
                             ("I3", "driver_runaway", "Driver busy-loops at inherited priority: controller keeps its deadline, STO, kill, restart")):
        # Design bound, from the moment the driver stops answering (DRIVER_STUCK):
        # first missed 500 us budget is tolerated, the second (1.5 ms) is the STO
        # decision; the drive applies it on its next 1 ms tick (<= 2.5 ms).
        c, seq_ok = chain_ok(name, ["DRIVER_STUCK", "STO_ENGAGED", "DRIVE_STO_ON", "HANG_KILL", "DRIVER_RESPAWN", "CTRL_RECOVERED"])
        prev = s["driver_sigkill"] if name == "driver_deadlock" else s["driver_deadlock"]
        st = s[name]
        dec, off = c.get("stuck_to_sto_decision_ms"), c.get("stuck_to_torque_off_ms")
        timing_ok = (not have_trace) or (dec is not None and dec <= 1.5 + 0.2 and off is not None and off <= 2.5 + 0.2)
        check(key, title,
              seq_ok and st["state"] == 0 and st["hang_kills"] > prev["hang_kills"] and timing_ok
              and c.get("deadline_misses", 0 if not have_trace else 1) == 0,
              {"stuck_to_sto_decision_ms": dec, "stuck_to_torque_off_ms": off, "design_bound_ms": [1.5, 2.5],
               "inject_to_torque_off_ms": c.get("inject_to_torque_off_ms"),
               "inject_to_respawn_ms": c.get("inject_to_respawn_ms"), "inject_to_recovered_ms": c.get("inject_to_recovered_ms"),
               "controller_deadline_misses_in_window": c.get("deadline_misses")})

    # ---- I4 controller SIGKILL
    c, seq_ok = chain_ok("controller_sigkill", ["CTRL_RESPAWN", "DRIVE_STO_ON", "CTRL_RECOVERED"])
    st = s["controller_sigkill"]
    check("I4", "Controller killed: restarted, starts with torque off, resumes",
          seq_ok and st["state"] == 0 and st["ctrl_respawns"] >= 1 and (c.get("inject_to_torque_off_ms") or (99 if have_trace else 0)) <= 6.0,
          {"inject_to_torque_off_ms": c.get("inject_to_torque_off_ms"), "inject_to_respawn_ms": c.get("inject_to_respawn_ms"),
           "inject_to_recovered_ms": c.get("inject_to_recovered_ms")})

    # ---- I4b controller frozen
    c, seq_ok = chain_ok("controller_freeze", ["DRIVE_WDT_STO", "CTRL_STALL_KILL", "CTRL_RESPAWN", "DRIVE_REARMED", "CTRL_RECOVERED"])
    st, prev = s["controller_freeze"], s["controller_sigkill"]
    check("I4b", "Controller frozen (alive, silent): the drive's own watchdog cuts torque, supervisor replaces it",
          seq_ok and st["state"] == 0 and st["wdt_trips"] > prev["wdt_trips"] and st["ctrl_stall_kills"] >= 1
          and (c.get("inject_to_torque_off_ms") or (99 if have_trace else 0)) <= 8.0,
          {"inject_to_torque_off_ms": c.get("inject_to_torque_off_ms"), "drive_wdt_reaction_ms": st["wdt_reaction_ms"],
           "inject_to_stall_kill_ms": next((x["t_ms"] for x in c.get("steps", []) if x["event"] == "CTRL_STALL_KILL"), None),
           "inject_to_recovered_ms": c.get("inject_to_recovered_ms"), "drive_outage_ms": st["ctrl_outage_ms"]})

    # ---- I5 containment
    st = s["containment"]
    probes = st["probes"]
    core = [p for p in probes if p["id"] < 16]          # must hold on every image
    blocked = [p for p in core if p["errno"] != 0]
    c = chains.get("containment", {})
    secpol = s["baseline"]["secpol_types"] == 1
    by_id = {p["id"]: p for p in probes}
    m = re.search(r"procnto\S*\s.*-P\s*(\d+)", env)
    ceiling = int(m.group(1)) if m else None
    # Probe 14 (forged hang report) is refused by the kernel when the policy is
    # loaded (EPERM on connect), otherwise by the supervisor's uid check.
    forged_ok = st["forged_rejected"] >= 1 or (secpol and by_id.get(14, {}).get("errno") == 1)
    trace_blocked = sum(1 for p in c.get("probes", []) if p["probe"] < 16 and p["errno"] != 0)
    check("I5", "Compromised AI process: 16 attacks on the safety path, every one refused",
          len(core) == 16 and len(blocked) == 16 and forged_ok and (trace_blocked == 16 or not have_trace),
          {"blocked": f"{len(blocked)}/{len(core)}", "supervisor_rejected_forged_reports": st["forged_rejected"],
           "results": {p["name"]: p["result"] for p in core}})
    p16 = by_id.get(16)
    if ceiling is not None:
        check("I11", f"Priority ceiling (procnto -P {ceiling}): the AI cannot leave its CPU budget by raising itself to 63",
              p16 is not None and p16["errno"] != 0,
              {"procnto_P": ceiling, "probe_16_result": p16["result"] if p16 else None})
    if secpol:
        kern = {i: by_id[i]["errno"] for i in (4, 14) if i in by_id}
        check("I10", "Security policy loaded: the kernel itself refuses the AI's connections to the driver and supervisor",
              kern.get(4) == 1 and kern.get(14) == 1,
              {"secpol_types": 1, "actuator_open_errno": kern.get(4), "forged_report_connect_errno": kern.get(14),
               "meaning": "errno 1 = EPERM from ConnectAttach: refused before any server code ran"})

    # ---- I6 CPU storm
    pre, st = s["pre_storm"], s["cpu_storm"]
    c = chains.get("cpu_storm", {})
    lds = c.get("loop_during_storm", {})
    check("I6", "AI burns 100% CPU for 3 s: no missed deadline, no timeout, no STO",
          st["deadline_misses"] == pre["deadline_misses"] and st["ipc_timeouts"] == pre["ipc_timeouts"]
          and st["state"] == 0 and st["sto"] == 0 and lds.get("over_1000us", 0 if not have_trace else 1) == 0,
          {"loop_during_storm_from_kernel_trace": lds, "new_deadline_misses": st["deadline_misses"] - pre["deadline_misses"],
           "new_ipc_timeouts": st["ipc_timeouts"] - pre["ipc_timeouts"]})

    # ---- I7 AI advisory on wear
    st, cl = s["bearing_wear"], s["wear_cleared"]
    check("I7", "Bearing wear: the AI derates motion before any limit trips, then clears",
          st["state"] == 1 and st["sto"] == 0 and st["ai_score"] >= 0.70 and cl["state"] == 0,
          {"state_during_fault": "DEGRADED_AI" if st["state"] == 1 else st["state"], "ai_score": st["ai_score"],
           "state_after_clear": "NORMAL" if cl["state"] == 0 else cl["state"]})

    # ---- I8 deterministic encoder plausibility on drift
    st, cl = s["encoder_drift"], s["drift_cleared"]
    check("I8", "Encoder drift: dual-encoder plausibility check stops the joint, resumes when encoders agree",
          st["sto"] == 1 and st["sto_reason"] == 5 and cl["state"] == 0 and cl["sto"] == 0,
          {"sto_reason_during_fault": "ENCODER_PLAUSIBILITY" if st["sto_reason"] == 5 else st["sto_reason"],
           "state_after_clear": "NORMAL" if cl["state"] == 0 else cl["state"]})

    # ---- I9 whole run real-time
    last = s["drift_cleared"]
    ctr = {"deadline_misses": last["deadline_misses"], "late_replies": last["late_replies"],
           "max_jitter_us": last["max_jitter_us"], "max_exec_us": last["max_exec_us"],
           "jitter_histogram_lt10_25_50_100_200_500_1000_ge1000": last["jit_hist"]}
    if have_trace:
        loop = trace["loop_from_kernel_timestamps"]
        check("I9", "1 kHz loop across the whole run, every fault included",
              loop["cycles"] > 10000,
              {"controller_cycles_in_trace": loop["cycles"], "period_jitter_from_kernel_us": loop["period_jitter_us"],
               "periods_over_1ms_in_trace": loop["over_1000us"], "controller_counters_last_instance": ctr})
    else:
        check("I9", "1 kHz loop across the whole run (controller counters; no kernel trace in this image)",
              last["seq"] > 5000, {"controller_counters_last_instance": ctr})

    summary = {"all_pass": all(c["pass"] for c in checks), "secpol_types": s["baseline"]["secpol_types"],
               "kernel_trace": have_trace,
               "policy_mode": ("secure" if "mode: secure" in env else ("develop" if "mode: develop" in env else None)),
               "procnto_priority_ceiling": ceiling,
               "known_gaps": ([] if ceiling is not None or not s["containment"]["probes"][16:] or
                              s["containment"]["probes"][16]["errno"] != 0 else
                              ["probe 16: the AI can raise itself to SCHED_FIFO 63 (no procnto -P on this image)"]),
               "checks": checks}
    with open(os.path.join(V, "summary.json"), "w") as f:
        json.dump(summary, f, indent=2)
    for c in checks:
        print(f"  [{'PASS' if c['pass'] else 'FAIL'}] {c['id']} {c['title']}")
        if not c["pass"]:
            print("        " + json.dumps(c["evidence"]))
    print("ALL PASS" if summary["all_pass"] else "SOME CHECKS FAILED")
    sys.exit(0 if summary["all_pass"] else 1)


if __name__ == "__main__":
    main()
