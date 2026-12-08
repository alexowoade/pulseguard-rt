#!/usr/bin/env python3
"""Aggregate verification/bench/*.runN.json into verification/benchmarks.json (every run kept)."""
import json, os, re, sys
d, out = sys.argv[1], sys.argv[2]
runs = {}
for f in sorted(os.listdir(d)):
    m = re.match(r"(\w+)\.run(\d+)\.json$", f)
    if m:
        runs.setdefault(m.group(1), []).append(json.load(open(os.path.join(d, f))))
agg = {}
for k, rs in runs.items():
    a = {}
    for ph in ("idle", "cpu_storm"):
        ps = [r["phases"][ph] for r in rs]
        p999 = sorted(p["period_jitter_us"]["p999"] for p in ps)
        a[ph] = {"runs": len(ps),
                 "p99_us_each": [p["period_jitter_us"]["p99"] for p in ps],
                 "p999_us_each": [p["period_jitter_us"]["p999"] for p in ps],
                 "p999_us_median": p999[len(p999) // 2],
                 "max_us_worst": max(p["period_jitter_us"]["max"] for p in ps),
                 "missed_periods_each": [p["missed_periods"] for p in ps],
                 "periods_total": sum(r["cycles_per_phase"] for r in rs)}
    agg[k] = {"os": rs[0]["os"], "measuring_thread": rs[0]["measuring_thread"],
              "wake_mechanism": rs[0]["wake_mechanism"], "storm_threads": rs[0]["storm_threads"], "phases": a}
json.dump({"method": "bench/rt_bench.c, same source on both OSes; period jitter |dt - 1 ms| from CLOCK_MONOTONIC; "
                     "storm = 2 x ncpu busy threads in the default class; every run reported",
           "configs": agg, "raw_runs": runs}, open(out, "w"), indent=2)
for k, a in agg.items():
    for ph in ("idle", "cpu_storm"):
        p = a["phases"][ph]
        print(f"{k:14s} {ph:9s} p99.9 each {p['p999_us_each']}  worst max {p['max_us_worst']}  missed each {p['missed_periods_each']}")
