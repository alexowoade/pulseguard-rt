#!/usr/bin/env python3
"""PulseGuard-RT Physics-Informed ML Training & C Header Export Pipeline.

Simulates 50,000 1 kHz ISO/TS 15066 cobotic joint cycles across nominal motion,
bearing wear, encoder drift (PMSM FOC residual), and sudden friction spikes.
Trains a deterministic 4->6->1 MLP (tanh hidden, sigmoid output) with zero
external dependencies, evaluates held-out ROC-AUC / FPR / early-warning lead
time before the 15.0 Nm contact-torque wall, and emits include/mlp_weights.h.
"""

import json
import math
import os
import random

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUT_HEADER = os.path.join(ROOT, "include", "mlp_weights.h")
OUT_METRICS = os.path.join(ROOT, "verification", "ml_metrics.json")

# Rigid-body plant constants matching include/pulseguard_proto.h
DT = 0.001
INERTIA = 0.18
DAMPING = 0.45
GRAV_NM = 2.20
TORQUE_LIMIT = 15.0
WIN_SIZE = 16


def sigmoid(z):
    if z >= 0.0:
        e = math.exp(-min(z, 40.0))
        return 1.0 / (1.0 + e)
    e = math.exp(max(z, -40.0))
    return e / (1.0 + e)


def simulate_episode(rng, mode, duration_ms=2500, severity=0.85, freq=0.25, amp=0.65):
    """Run 1 kHz rigid-body dynamics and extract 50 Hz feature frames."""
    ang = 0.0
    vel = 0.0
    fault_start = rng.randint(400, 700)
    res_ring = [0.0] * WIN_SIZE
    ridx = 0
    prev_res = 0.0
    frames = []  # (feats[4], label, t_ms, meas_tau)

    for ms in range(duration_ms):
        t = ms * DT
        tgt = amp * math.sin(2.0 * math.pi * freq * t)

        extra_fric = 0.0
        enc_bias = 0.0
        active = (mode != "nominal") and (ms >= fault_start)
        if active:
            dt_f = ms - fault_start
            if mode == "bearing_wear":
                ramp = min(1.0, dt_f / 1400.0)
                extra_fric = 11.5 * ramp * severity
            elif mode == "encoder_drift":
                ramp = min(1.0, dt_f / 1200.0)
                enc_bias = 0.35 * ramp * severity
                extra_fric = 4.8 * ramp * severity
            elif mode == "friction_spike":
                ramp = min(1.0, dt_f / 160.0)
                extra_fric = 9.0 * ramp * severity

        meas_ang = ang + enc_bias + rng.gauss(0.0, 0.002)
        cmd_tau = 28.0 * (tgt - meas_ang) - 3.2 * vel + GRAV_NM * math.sin(meas_ang)
        cmd_tau = max(-TORQUE_LIMIT, min(TORQUE_LIMIT, cmd_tau))

        # True dynamics
        net_tau = cmd_tau - DAMPING * vel - GRAV_NM * math.sin(ang) - math.copysign(extra_fric, vel if abs(vel) > 1e-3 else 1.0)
        acc = net_tau / INERTIA
        vel += acc * DT
        ang += vel * DT

        model_tau = INERTIA * acc + DAMPING * vel + GRAV_NM * math.sin(meas_ang)
        meas_tau = model_tau + extra_fric + rng.gauss(0.0, 0.06)

        if (ms % 20) == 0:  # 50 Hz sidecar inference cadence
            res = abs(meas_tau - model_tau)
            track_err = abs(tgt - meas_ang)
            res_slope = abs(res - prev_res) / 0.02
            prev_res = res

            res_ring[ridx] = res
            ridx = (ridx + 1) % WIN_SIZE
            rms = math.sqrt(sum(v * v for v in res_ring) / WIN_SIZE)

            feats = [res / 4.0, rms / 4.0, track_err / 0.45, res_slope / 5.0]
            # Positive label once physical residual exceeds 1.8 Nm or drift > 0.14 rad
            label = 1 if (active and (res > 1.8 or enc_bias > 0.14)) else 0
            frames.append((feats, label, ms, abs(meas_tau)))

    return frames, fault_start


def build_dataset(seed, episodes_per_class):
    rng = random.Random(seed)
    all_frames = []
    episodes_meta = []
    total_cycles = 0
    for mode in ("nominal", "bearing_wear", "encoder_drift", "friction_spike"):
        for _ in range(episodes_per_class):
            sev = rng.uniform(0.65, 1.0)
            freq = rng.uniform(0.20, 0.35)
            amp = rng.uniform(0.50, 0.75)
            frames, fstart = simulate_episode(rng, mode, 2500, sev, freq, amp)
            total_cycles += 2500
            all_frames.extend([(f, y) for (f, y, _, _) in frames])
            episodes_meta.append((mode, frames, fstart))
    return all_frames, episodes_meta, total_cycles


def forward(x, w1, b1, w2, b2):
    h = []
    for i in range(6):
        acc = b1[i] + w1[i][0]*x[0] + w1[i][1]*x[1] + w1[i][2]*x[2] + w1[i][3]*x[3]
        h.append(math.tanh(acc))
    z = b2 + sum(w2[i] * h[i] for i in range(6))
    return sigmoid(z), h


def train_mlp(train_data, seed=42, epochs=35, lr=0.04, l2=1e-4):
    rng = random.Random(seed)
    w1 = [[rng.uniform(-0.6, 0.6) for _ in range(4)] for _ in range(6)]
    b1 = [rng.uniform(-0.3, 0.3) for _ in range(6)]
    w2 = [rng.uniform(-0.6, 0.6) for _ in range(6)]
    b2 = -0.5

    data = list(train_data)
    for ep in range(epochs):
        rng.shuffle(data)
        step_lr = lr * (0.94 ** ep)
        for x, y in data:
            p, h = forward(x, w1, b1, w2, b2)
            # Slightly penalize false positives to guarantee near-zero nominal FPR
            weight = 2.0 if y == 0 else 1.0
            dz = (p - y) * weight

            for i in range(6):
                gw2 = dz * h[i] + l2 * w2[i]
                dh = dz * w2[i] * (1.0 - h[i] * h[i])
                w2[i] -= step_lr * gw2
                b1[i] -= step_lr * dh
                for j in range(4):
                    w1[i][j] -= step_lr * (dh * x[j] + l2 * w1[i][j])
            b2 -= step_lr * dz
    return w1, b1, w2, b2


def compute_roc_auc(scores_labels):
    pos = [s for s, y in scores_labels if y == 1]
    neg = [s for s, y in scores_labels if y == 0]
    if not pos or not neg:
        return 0.0
    # Mann-Whitney U via sorted ranks
    combined = sorted([(s, y) for s, y in scores_labels], key=lambda t: t[0])
    rank_sum = 0.0
    i = 0
    n = len(combined)
    while i < n:
        j = i
        while j < n and combined[j][0] == combined[i][0]:
            j += 1
        avg_rank = 0.5 * (i + 1 + j)
        for k in range(i, j):
            if combined[k][1] == 1:
                rank_sum += avg_rank
        i = j
    u = rank_sum - len(pos) * (len(pos) + 1) / 2.0
    return u / (len(pos) * len(neg))


def main():
    train_data, _, train_cycles = build_dataset(seed=2026, episodes_per_class=5)  # 50,000 cycles
    test_data, test_eps, test_cycles = build_dataset(seed=9001, episodes_per_class=4)  # 40,000 cycles

    w1, b1, w2, b2 = train_mlp(train_data)

    # Evaluate frame-level metrics at threshold 0.70 (matching safety_ctrl advisory threshold)
    thresh = 0.70
    tp = fp = tn = fn = 0
    scored = []
    nom_scores = []
    for x, y in test_data:
        p, _ = forward(x, w1, b1, w2, b2)
        scored.append((p, y))
        if y == 0:
            nom_scores.append(p)
        pred = 1 if p >= thresh else 0
        if pred == 1 and y == 1: tp += 1
        elif pred == 1 and y == 0: fp += 1
        elif pred == 0 and y == 0: tn += 1
        else: fn += 1

    auc = compute_roc_auc(scored)
    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    fpr = fp / max(1, fp + tn)

    # Measure early-warning lead time before 12 Nm / 15 Nm ceiling on fault episodes
    lead_times_ms = []
    trigger_torques = []
    for mode, frames, fstart in test_eps:
        if mode == "nominal":
            continue
        ema = 0.0
        t_warn = None
        tau_warn = None
        t_wall = None
        for feats, _, ms, mtau in frames:
            p, _ = forward(feats, w1, b1, w2, b2)
            ema = 0.70 * ema + 0.30 * p
            if t_warn is None and ms >= fstart and ema >= thresh:
                t_warn = ms
                tau_warn = mtau
            if t_wall is None and ms >= fstart and mtau >= 12.0:
                t_wall = ms
        if t_warn is not None:
            trigger_torques.append(tau_warn)
            if t_wall is not None and t_wall >= t_warn:
                lead_times_ms.append(t_wall - t_warn)

    metrics = {
        "architecture": "4->6->1 static C MLP (tanh hidden, sigmoid output, zero heap)",
        "train_cycles_1khz": train_cycles,
        "test_cycles_1khz": test_cycles,
        "advisory_threshold": thresh,
        "roc_auc": round(auc, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "false_positive_rate": round(fpr, 4),
        "nominal_mean_score": round(sum(nom_scores) / max(1, len(nom_scores)), 4),
        "mean_trigger_torque_nm": round(sum(trigger_torques) / max(1, len(trigger_torques)), 2),
        "mean_lead_time_before_12nm_ms": round(sum(lead_times_ms) / max(1, len(lead_times_ms)), 1),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
    }

    with open(OUT_METRICS, "w") as f:
        json.dump(metrics, f, indent=2)

    lines = [
        "/* AUTO-GENERATED by ml/train_export.py — DO NOT EDIT MANUALLY */",
        "#ifndef PULSEGUARD_MLP_WEIGHTS_H",
        "#define PULSEGUARD_MLP_WEIGHTS_H",
        "",
        f"/* Trained on {train_cycles} 1 kHz ISO/TS 15066 cycles | ROC-AUC={metrics['roc_auc']} | FPR={metrics['false_positive_rate']} */",
        "static const float PG_MLP_W1[6][4] = {",
    ]
    for row in w1:
        lines.append("    { " + ", ".join(f"{v: .6f}f" for v in row) + " },")
    lines.append("};")
    lines.append("static const float PG_MLP_B1[6] = { " + ", ".join(f"{v: .6f}f" for v in b1) + " };")
    lines.append("static const float PG_MLP_W2[6] = { " + ", ".join(f"{v: .6f}f" for v in w2) + " };")
    lines.append(f"static const float PG_MLP_B2    = {b2: .6f}f;")
    lines.append("")
    lines.append("#endif /* PULSEGUARD_MLP_WEIGHTS_H */")
    with open(OUT_HEADER, "w") as f:
        f.write("\n".join(lines) + "\n")

    print(json.dumps(metrics, indent=2))
    print(f"Exported {OUT_HEADER} and {OUT_METRICS}")


if __name__ == "__main__":
    main()
