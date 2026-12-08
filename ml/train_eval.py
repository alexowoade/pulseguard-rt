#!/usr/bin/env python3
"""Train the 4-6-1 advisory MLP and evaluate it honestly against baselines.

Input: CSV from build/gen_dataset (same C plant, control law and features as
the QNX target). Outputs:
  include/mlp_weights.h          weights for anomaly_sidecar
  verification/ml_metrics.json   evaluation

Ground truth comes from the simulator, never from the model's inputs:
  - a fault episode is "faulty" from its onset time
  - for training, frames are labelled positive from 10% into the fault ramp
    (150 ms for wear, 120 ms for drift); before that the fault is physically
    below the sensor noise

Evaluation is event-level on held-out episodes. The MLP uses the runtime
filter (score EMA alpha 0.30, derate threshold 0.70). The two baselines get
the most sensitive limits that give zero false alarms on the training
negatives. Nothing is tuned on the test split.
"""
import json
import math
import os
import sys

import numpy as np

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUT_HEADER = os.path.join(ROOT, "include", "mlp_weights.h")
OUT_METRICS = os.path.join(ROOT, "verification", "ml_metrics.json")

FRAME_MS = 20
EMA = 0.30
THRESH = 0.70
RAMP_MS = {"wear": 1500, "drift": 1200}
LABEL_FRACTION = 0.10


def load(path):
    import csv
    rows = list(csv.DictReader(open(path)))
    eps = {}
    for r in rows:
        e = eps.setdefault(int(r["episode"]), {"split": r["split"], "kind": r["kind"],
                                               "sev": float(r["severity"]), "onset": int(r["onset_ms"]),
                                               "t": [], "X": [], "fric": [], "bias": []})
        e["t"].append(int(r["t_ms"]))
        e["X"].append([float(r["f0"]), float(r["f1"]), float(r["f2"]), float(r["f3"])])
        e["fric"].append(float(r["friction_nm"]))
        e["bias"].append(float(r["bias_rad"]))
    for e in eps.values():
        e["t"] = np.array(e["t"])
        e["X"] = np.array(e["X"], dtype=np.float32)
        e["fric"] = np.array(e["fric"])
        e["bias"] = np.array(e["bias"])
    return eps


def train_labels(e):
    y = np.zeros(len(e["t"]), dtype=np.float32)
    if e["kind"] in RAMP_MS:
        y[e["t"] >= e["onset"] + LABEL_FRACTION * RAMP_MS[e["kind"]]] = 1.0
    return y


# ---------------- MLP (numpy, Adam) ----------------
def forward(p, X):
    h = np.tanh(X @ p["W1"].T + p["b1"])
    z = h @ p["W2"] + p["b2"]
    return 1.0 / (1.0 + np.exp(-np.clip(z, -30, 30))), h


def train_mlp(X, y, w, seed=2026, epochs=60, lr=0.01, l2=1e-4):
    rng = np.random.default_rng(seed)
    p = {"W1": rng.normal(0, 0.5, (6, 4)), "b1": np.zeros(6), "W2": rng.normal(0, 0.5, 6), "b2": np.array(0.0)}
    m = {k: np.zeros_like(v) for k, v in p.items()}
    v = {k: np.zeros_like(val) for k, val in p.items()}
    n = len(y)
    for ep in range(epochs):
        idx = rng.permutation(n)
        for s in range(0, n, 4096):
            b = idx[s:s + 4096]
            xb, yb, wb = X[b], y[b], w[b]
            pr, h = forward(p, xb)
            dz = (pr - yb) * wb / wb.sum()
            g = {"W2": h.T @ dz + l2 * p["W2"], "b2": np.array(dz.sum())}
            dh = np.outer(dz, p["W2"]) * (1 - h * h)
            g["W1"] = dh.T @ xb + l2 * p["W1"]
            g["b1"] = dh.sum(0)
            t = ep * (n // 4096 + 1) + s // 4096 + 1
            for k in p:
                m[k] = 0.9 * m[k] + 0.1 * g[k]
                v[k] = 0.999 * v[k] + 0.001 * g[k] ** 2
                p[k] = p[k] - lr * (m[k] / (1 - 0.9 ** t)) / (np.sqrt(v[k] / (1 - 0.999 ** t)) + 1e-8)
    return p


# ---------------- Detectors (episode -> per-frame alarm statistic) ----------------
def ema_filter(raw):
    out = np.empty_like(raw)
    s = 0.0
    for i, r in enumerate(raw):
        s = (1 - EMA) * s + EMA * r
        out[i] = s
    return out


def det_mlp(p):
    return lambda e: ema_filter(forward(p, e["X"])[0])


def raw_threshold_stats(e):
    """Plain limits on RMS residual (Nm) and encoder discrepancy (rad)."""
    return e["X"][:, 1] * 4.0, e["X"][:, 2] * 0.25


def raw_cusum_stats(e, drift_res=0.15, drift_disc=0.01):
    """One-sided CUSUM on RMS residual (Nm) and encoder discrepancy (rad)."""
    a = e["X"][:, 1] * 4.0 - drift_res
    d = e["X"][:, 2] * 0.25 - drift_disc
    s1 = np.empty(len(a)); s2 = np.empty(len(d))
    x1 = x2 = 0.0
    for i in range(len(a)):
        x1 = max(0.0, x1 + a[i]); x2 = max(0.0, x2 + d[i])
        s1[i] = x1; s2[i] = x2
    return s1, s2


def make_two_channel(raw, k1, k2):
    cache = {}
    def f(e):
        key = id(e)
        if key not in cache:
            cache[key] = raw(e)
        a, b = cache[key]
        return np.maximum(a / k1, b / k2)
    return f


def tune_zero_fa(raw, eps, margin=1.05):
    """Most sensitive limits with zero false alarms on the training negatives:
    each channel's limit is just above the largest value it reached on any
    training negative episode."""
    neg = [e for e in eps if e["kind"] in ("nominal", "emi")]
    k1 = max(float(raw(e)[0].max()) for e in neg) * margin
    k2 = max(float(raw(e)[1].max()) for e in neg) * margin
    return k1, k2


def first_alarm(stat, thresh=1.0):
    hit = np.nonzero(stat >= thresh)[0]
    return int(hit[0]) if len(hit) else None


def evaluate(det, eps, thresh=1.0):
    neg_eps = [e for e in eps if e["kind"] in ("nominal", "emi")]
    pos_eps = [e for e in eps if e["kind"] in RAMP_MS]
    fa = {"nominal": 0, "emi": 0}
    neg_ms = 0
    for e in neg_eps:
        neg_ms += int(e["t"][-1]) + FRAME_MS
        if first_alarm(det(e), thresh) is not None:
            fa[e["kind"]] += 1
    delays, mags, missed, early = {"wear": [], "drift": []}, {"wear": [], "drift": []}, 0, 0
    for e in pos_eps:
        stat = det(e)
        pre = e["t"] < e["onset"]
        if first_alarm(stat[pre], thresh) is not None:
            early += 1
        i = first_alarm(np.where(pre, 0.0, stat), thresh)
        if i is None:
            missed += 1
            continue
        delays[e["kind"]].append(int(e["t"][i]) - e["onset"])
        mags[e["kind"]].append(float(e["fric"][i] if e["kind"] == "wear" else e["bias"][i]))
    q = lambda a, p: float(np.percentile(a, p)) if a else None
    return {
        "fault_episodes": len(pos_eps),
        "detected": len(pos_eps) - missed,
        "missed": missed,
        "alarm_before_onset": early,
        "false_alarm_episodes": fa,
        "negative_episodes": {"nominal": sum(e["kind"] == "nominal" for e in neg_eps),
                              "emi": sum(e["kind"] == "emi" for e in neg_eps)},
        "negative_hours": round(neg_ms / 3.6e6, 3),
        "wear_delay_ms": {"median": q(delays["wear"], 50), "p95": q(delays["wear"], 95)},
        "wear_friction_at_alarm_nm": {"median": q(mags["wear"], 50), "p95": q(mags["wear"], 95)},
        "drift_delay_ms": {"median": q(delays["drift"], 50), "p95": q(delays["drift"], 95)},
        "drift_bias_at_alarm_rad": {"median": q(mags["drift"], 50), "p95": q(mags["drift"], 95)},
    }


def roc_auc(scores, labels):
    order = np.argsort(scores)
    ranks = np.empty(len(scores))
    ranks[order] = np.arange(1, len(scores) + 1)
    pos = labels == 1
    npos, nneg = pos.sum(), (~pos).sum()
    return float((ranks[pos].sum() - npos * (npos + 1) / 2) / (npos * nneg))


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "build", "dataset.csv")
    eps = load(path)
    train = [e for e in eps.values() if e["split"] == "train"]
    test = [e for e in eps.values() if e["split"] == "test"]

    X = np.concatenate([e["X"] for e in train])
    y = np.concatenate([train_labels(e) for e in train])
    # Weight negatives so false alarms cost more than a slightly later detection
    w = np.where(y == 0, 3.0, 1.0).astype(np.float32)
    p = train_mlp(X, y, w)

    # Baselines: tuned on the training split for zero false alarms
    thr_params = tune_zero_fa(raw_threshold_stats, train)
    # CUSUM: also choose each channel's drift allowance on the training split
    # (zero false alarms first, then the shortest mean training delay)
    best = None
    pos_train = [e for e in train if e["kind"] in RAMP_MS]
    for dr in (0.1, 0.2, 0.3, 0.5, 0.75, 1.0, 1.5):
        for dd in (0.0005, 0.001, 0.002, 0.004):
            raw = lambda e, dr=dr, dd=dd: raw_cusum_stats(e, dr, dd)
            k1, k2 = tune_zero_fa(raw, train)
            k1, k2 = max(k1, 1e-3), max(k2, 1e-4)
            det = make_two_channel(raw, k1, k2)
            delays = []
            for e in pos_train:
                i = first_alarm(np.where(e["t"] < e["onset"], 0.0, det(e)))
                delays.append(10000 if i is None else int(e["t"][i]) - e["onset"])
            score = float(np.mean(delays))
            if best is None or score < best[0]:
                best = (score, dr, dd, k1, k2)
    _, cus_dr, cus_dd, ck1, ck2 = best
    cus_raw = lambda e: raw_cusum_stats(e, cus_dr, cus_dd)

    mlp_det = det_mlp(p)
    results = {
        "mlp_4_6_1": evaluate(mlp_det, test, THRESH),
        "threshold_baseline": dict(evaluate(make_two_channel(raw_threshold_stats, *thr_params), test),
                                   params={"rms_residual_limit_nm": round(thr_params[0], 3),
                                           "encoder_discrepancy_limit_rad": round(thr_params[1], 4)}),
        "cusum_baseline": dict(evaluate(make_two_channel(cus_raw, ck1, ck2), test),
                               params={"drift_residual_nm": cus_dr, "drift_discrepancy_rad": cus_dd,
                                       "h_residual": round(ck1, 3), "h_discrepancy": round(ck2, 4)}),
    }
    results["mlp_4_6_1"]["train_false_alarm_episodes"] = sum(
        1 for e in train if e["kind"] in ("nominal", "emi") and first_alarm(mlp_det(e), THRESH) is not None)

    # Frame-level AUC with ground truth = fault active (from onset), raw and EMA scores
    sc, lab = [], []
    for e in test:
        sc.append(mlp_det(e))
        lab.append(((e["kind"] in RAMP_MS) & (e["t"] >= e["onset"])).astype(int) if e["kind"] in RAMP_MS
                   else np.zeros(len(e["t"]), dtype=int))
    sc, lab = np.concatenate(sc), np.concatenate(lab)

    metrics = {
        "model": "4-6-1 MLP, tanh hidden, sigmoid output, static C arrays, zero heap",
        "data": "build/gen_dataset: same C plant, control law and feature code as the QNX target",
        "train_episodes": len(train),
        "test_episodes": len(test),
        "episode_seconds": 6,
        "episode_kinds": ["nominal", "emi (torque-sensor EMI bursts, hard negative)", "wear", "drift"],
        "runtime_filter": {"ema_alpha": EMA, "derate_threshold": THRESH},
        "label_rule": "positive from 10% into the fault ramp (simulator ground truth, not a feature threshold)",
        "frame_auc_fault_active_from_onset": round(roc_auc(sc, lab), 4),
        "event_level": results,
        "reading": ("Detection delay counts from physical fault onset. Every detector was tuned on the "
                    "training split only. Design consequence: encoder drift is caught by a deterministic "
                    "dual-encoder plausibility limit inside safety_ctrl; the MLP is used for wear."),
    }
    os.makedirs(os.path.dirname(OUT_METRICS), exist_ok=True)
    with open(OUT_METRICS, "w") as f:
        json.dump(metrics, f, indent=2)

    W1, b1, W2, b2 = p["W1"], p["b1"], p["W2"], float(p["b2"])
    lines = [
        "/* AUTO-GENERATED by ml/train_eval.py from build/gen_dataset. DO NOT EDIT. */",
        "#ifndef PULSEGUARD_MLP_WEIGHTS_H",
        "#define PULSEGUARD_MLP_WEIGHTS_H",
        "",
        f"/* {len(train)} training episodes; see verification/ml_metrics.json */",
        "static const float PG_MLP_W1[6][4] = {",
    ]
    lines += ["    { " + ", ".join(f"{v: .6f}f" for v in row) + " }," for row in W1]
    lines += ["};",
              "static const float PG_MLP_B1[6] = { " + ", ".join(f"{v: .6f}f" for v in b1) + " };",
              "static const float PG_MLP_W2[6] = { " + ", ".join(f"{v: .6f}f" for v in W2) + " };",
              f"static const float PG_MLP_B2    = {b2: .6f}f;",
              "",
              "#endif /* PULSEGUARD_MLP_WEIGHTS_H */"]
    with open(OUT_HEADER, "w") as f:
        f.write("\n".join(lines) + "\n")
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
