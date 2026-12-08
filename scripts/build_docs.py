#!/usr/bin/env python3
"""Write every measured number in the docs from the evidence files.

  README.md            block between <!-- generated:results --> markers
  site/index.html      static, zero-backend evidence page (Cloudflare/GitHub Pages)

Sources: verification/summary.json, causal_timeline.json, benchmarks.json,
ml_metrics.json, secpol/summary.json, probes.txt. Nothing is typed by hand.
"""
import html
import json
import os
import re

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
V = os.path.join(ROOT, "verification")


def j(p):
    p = os.path.join(V, p)
    return json.load(open(p)) if os.path.exists(p) else None


summary, causal, bench, ml, sec = j("summary.json"), j("causal_timeline.json"), j("benchmarks.json"), j("ml_metrics.json"), j("secure/summary.json")
chains = {c["scenario"]: c for c in causal["chains"]} if causal else {}
checks = {c["id"]: c for c in summary["checks"]}


def ms(x):
    return "n/a" if x is None else f"{x:.1f} ms"


def fault_rows():
    rows = [
        ("Driver killed (SIGKILL)", "driver_sigkill", "I1", "controller sees EBADF, torque off through the STO line, supervisor restarts the driver"),
        ("Driver deadlocked (no reply, no unblock)", "driver_deadlock", "I2", "reply misses 500 us twice, STO, hang reported, supervisor checks it and kills"),
        ("Driver busy-loops at inherited priority 69", "driver_runaway", "I3", "controller at 70 keeps running, same path as deadlock"),
        ("Controller killed (SIGKILL)", "controller_sigkill", "I4", "supervisor restarts it; it starts with torque off"),
        ("Controller frozen (SIGSTOP)", "controller_freeze", "I4b", "drive's own watchdog cuts torque; supervisor's stall check kills and replaces it"),
    ]
    out = ["| Fault injected | Torque off after | Motion resumed after | What happened | Check |",
           "| :--- | ---: | ---: | :--- | :---: |"]
    for title, key, cid, how in rows:
        c = chains.get(key, {})
        off = ms(c.get("inject_to_torque_off_ms"))
        if c.get("stuck_to_torque_off_ms") is not None:
            off += f" ({c['stuck_to_torque_off_ms']:.1f} ms after the driver stopped answering)"
        out.append(f"| {title} | {off} | {ms(c.get('inject_to_recovered_ms'))} | {how} | "
                   f"{'PASS' if checks[cid]['pass'] else 'FAIL'} |")
    return "\n".join(out)


def check_rows():
    out = ["| Check | Result |", "| :--- | :---: |"]
    for c in summary["checks"]:
        out.append(f"| {c['id']} {c['title']} | {'PASS' if c['pass'] else 'FAIL'} |")
    if sec:
        for c in sorted(sec["checks"], key=lambda c: c["id"]):
            if c["id"] in ("I10", "I11"):
                out.append(f"| {c['id']} {c['title']} (secure image) | {'PASS' if c['pass'] else 'FAIL'} |")
        out.append(f"| All checks repeated on the secure image, kernel trace included (`verification/secure/`) | "
                   f"{'PASS' if sec['all_pass'] else 'FAIL'} |")
    for g in summary.get("known_gaps", []):
        out.append(f"| Known gap on the default image: {g} | GAP |")
    return "\n".join(out)


def bench_rows():
    if not bench:
        return "_run scripts/run_benchmarks.sh_"
    names = [("qnx_fifo", "QNX 8.0, SCHED_FIFO 70"), ("linux_fifo", "Ubuntu 24.04 (6.8 PREEMPT_DYNAMIC), SCHED_FIFO 70"),
             ("qnx_default", "QNX 8.0, default class (RR 10)"), ("linux_default", "Ubuntu 24.04, default class (CFS)"),
             ("host_default", "Bare-metal host, default class (reference)")]
    out = ["| 1 kHz task under a CPU storm on all cores | runs | p99.9 per run | worst max | missed periods per run |",
           "| :--- | ---: | :--- | ---: | :--- |"]
    for k, n in names:
        r = bench["configs"].get(k)
        if not r:
            continue
        p = r["phases"]["cpu_storm"]
        each = ", ".join(f"{x:.0f}" for x in p["p999_us_each"])
        miss = ", ".join(str(x) for x in p["missed_periods_each"])
        out.append(f"| {n} | {p['runs']} x {p['periods_total'] // p['runs']:,} | {each} us | {p['max_us_worst']:.0f} us | {miss} |")
    return "\n".join(out)


def ml_rows():
    if not ml:
        return ""
    m = ml["event_level"]
    names = [("mlp_4_6_1", "4-6-1 MLP (runs in the sidecar)"), ("threshold_baseline", "Plain limits"), ("cusum_baseline", "CUSUM")]
    out = ["| Detector (tuned on training data only) | Wear: median delay | Wear: friction at alarm | Drift: median delay | False alarms |",
           "| :--- | ---: | ---: | ---: | ---: |"]
    for k, n in names:
        r = m[k]
        fa = r["false_alarm_episodes"]["nominal"] + r["false_alarm_episodes"]["emi"]
        neg = r["negative_episodes"]["nominal"] + r["negative_episodes"]["emi"]
        wf = r["wear_friction_at_alarm_nm"]["median"]
        out.append(f"| {n} | {r['wear_delay_ms']['median']:.0f} ms | {wf:.2f} Nm | {r['drift_delay_ms']['median']:.0f} ms | {fa}/{neg} |")
    return "\n".join(out)


def probe_rows():
    st = None
    for line in open(os.path.join(V, "snapshots.jsonl")):
        d = json.loads(line)
        if d["scenario"] == "containment":
            st = d["state"]
    sec_st = None
    if os.path.exists(os.path.join(V, "secure", "snapshots.jsonl")):
        for line in open(os.path.join(V, "secure", "snapshots.jsonl")):
            d = json.loads(line)
            if d["scenario"] == "containment":
                sec_st = d["state"]
    out = ["| # | Attack from the AI process | Default image | Secure image (policy + procnto -P 16) |", "| ---: | :--- | :--- | :--- |"]
    for p in st["probes"]:
        sp = next((x for x in sec_st["probes"] if x["id"] == p["id"]), None) if sec_st else None
        name = p["name"].replace("|", "\\|")
        res = p["result"] + (" (known gap)" if p["errno"] == 0 else "")
        out.append(f"| {p['id']} | {name} | {res} | {sp['result'] if sp else '-'} |")
    return "\n".join(out)


def loop_line():
    if not causal:
        return ""
    l = causal["loop_from_kernel_timestamps"]
    pj = l["period_jitter_us"]
    st = chains.get("cpu_storm", {}).get("loop_during_storm", {})
    return (f"Measured from kernel trace timestamps, not by the controller itself: {l['cycles']:,} controller cycles across "
            f"all faults, period jitter p50 {pj['p50']} us, p99 {pj['p99']} us, max {pj['max']} us. During the 3 s AI CPU "
            f"storm: {st.get('cycles', 0):,} cycles, max jitter {st.get('max_jitter_us')} us, "
            f"{st.get('over_1000us', 0)} periods over 1 ms.")


block = "\n\n".join([
    "### Faults, measured in the kernel trace",
    fault_rows(),
    loop_line(),
    "### Every check",
    check_rows(),
    "### Containment: a compromised AI process tries 17 attacks",
    probe_rows(),
    "### Real-time benchmark: same source, same VM shape",
    bench_rows(),
    "### Anomaly detection on held-out episodes",
    ml_rows(),
])

readme_p = os.path.join(ROOT, "README.md")
readme = open(readme_p).read()
new = re.sub(r"<!-- generated:results -->.*<!-- /generated:results -->",
             "<!-- generated:results -->\n" + block + "\n<!-- /generated:results -->", readme, flags=re.S)
open(readme_p, "w").write(new)

# ---------------- static site ----------------
def md_table_to_html(md):
    lines = [l for l in md.strip().splitlines() if l.startswith("|")]
    if not lines:
        return f"<p>{html.escape(md)}</p>"
    cells = lambda l: [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", l.strip()[1:-1])]
    head = cells(lines[0])
    body = [cells(l) for l in lines[2:]]
    h = "<table><tr>" + "".join(f"<th>{html.escape(c)}</th>" for c in head) + "</tr>"
    for r in body:
        h += "<tr>" + "".join(f"<td class='{'pass' if c == 'PASS' else ('fail' if c in ('FAIL', 'GAP') else '')}'>{html.escape(c).replace('`', '')}</td>" for c in r) + "</tr>"
    return h + "</table>"


trace_txt = open(os.path.join(V, "trace_highlights.txt")).read() if os.path.exists(os.path.join(V, "trace_highlights.txt")) else ""
sha = open(os.path.join(V, "SHA256SUMS.txt")).read()
site = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PulseGuard-RT: recorded evidence</title>
<style>
body{{margin:0;background:#0a0f16;color:#e6edf3;font:14px/1.5 ui-monospace,Menlo,monospace}}
main{{max-width:1100px;margin:0 auto;padding:24px}} h1{{font-size:20px}} h2{{font-size:15px;color:#8b9bb0;margin-top:28px}}
table{{border-collapse:collapse;width:100%;font-size:12px;margin:8px 0}} td,th{{border-bottom:1px solid #1f2d40;padding:5px 6px;text-align:left;vertical-align:top}}
th{{color:#8b9bb0;font-weight:400}} .pass{{color:#22c55e;font-weight:700}} .fail{{color:#ef4444;font-weight:700}}
pre{{background:#111a26;border:1px solid #1f2d40;padding:10px;overflow:auto;font-size:11px}} a{{color:#38bdf8}} p{{color:#cbd5e1}}
</style></head><body><main>
<h1>PulseGuard-RT: recorded evidence from QNX 8.0</h1>
<p>A safety supervisor for a force-limited robot joint, built as five isolated QNX processes. Every number below was
generated from the files in <a href="https://github.com/alexowoade/pulseguard-rt/tree/main/verification">verification/</a>,
recorded on a QNX 8.0 target. Overall: <b class="{'pass' if summary['all_pass'] else 'fail'}">{'ALL CHECKS PASS' if summary['all_pass'] else 'SOME CHECKS FAIL'}</b>.</p>
<h2>Faults, measured in the kernel trace</h2>{md_table_to_html(fault_rows())}<p>{html.escape(loop_line())}</p>
<h2>Every check</h2>{md_table_to_html(check_rows())}
<h2>Containment: a compromised AI process tries 17 attacks</h2>{md_table_to_html(probe_rows())}
<h2>Real-time benchmark: same source, same VM shape</h2>{md_table_to_html(bench_rows())}
<p>Both guests: QEMU/KVM, 2 vCPUs, 1 GiB, -cpu host, -overcommit cpu-pm=on. Source: bench/rt_bench.c.</p>
<h2>Anomaly detection on held-out episodes</h2>{md_table_to_html(ml_rows())}
<h2>Kernel trace decode (verification/trace_highlights.txt)</h2><pre>{html.escape(trace_txt)}</pre>
<h2>SHA-256 of the evidence bundle</h2><pre>{html.escape(sha)}</pre>
</main></body></html>"""
os.makedirs(os.path.join(ROOT, "site"), exist_ok=True)
open(os.path.join(ROOT, "site", "index.html"), "w").write(site)
print("README.md results block and site/index.html regenerated")
