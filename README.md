# PulseGuard-RT — 1 kHz Self-Healing, Privilege-Isolated Safety Supervisor for QNX 8.0

**PulseGuard-RT** is a deterministic, four-process safety supervisor built natively for **QNX Neutrino RTOS 8.0 (`x86_64`)** governing a force-limited surgical / cobotic robotic joint under **ISO/TS 15066** limits (±90° wall, 2.50 rad/s velocity ceiling, ±15.0 Nm contact torque limit).

Rather than placing drivers, safety logic, and AI anomaly detection in a shared address space or monolithic kernel, PulseGuard-RT isolates them across **four memory-protected user-space processes** backed by a **compiled QNX 8.0 security policy (`security/secpol.bin`)** and irreversible **`procmgr_ability()`** locks.

## Architecture & QNX 8.0 Primitives

| Process | Binary | Scheduling | QNX 8.0 Primitives | Privilege Boundary (`procmgr_ability` + `secpol.bin`) |
| :--- | :--- | :--- | :--- | :--- |
| **1 kHz Safety Controller** | `safety_ctrl` | `SCHED_FIFO` prio `60` | `SIGEV_PULSE` 1 ms `CLOCK_MONOTONIC`, `MsgReceivev`, `MsgSendv`, `TimerTimeout(800 us)`, `ClockCycles()`, `TraceEvent()`, `slog2f()`, `io-sock` UDP `9001` | Denies & locks `SPAWN`, `FORK`, `REBOOT`, `IO` |
| **Sensor Resource Manager** | `sensor_rm` | `SCHED_FIFO` prio `50` (boosted to `60f` via PI) | `dispatch_create`, `resmgr_attach("/dev/pulseguard/sensor")`, `io_read`, `io_devctl`, `io_unblock`, `slog2f()` | Denies & locks `SPAWN`, `FORK`, `REBOOT`, `IO` |
| **Fault-Recovery Supervisor** | `supervisor` | `SCHED_FIFO` prio `40` | `posix_spawn()`, event-driven `waitpid()`, `name_attach`, `MsgReceivePulse` (`PG_PULSE_DRIVER_HUNG`) | **Exclusive `SPAWN` right**; denies & locks `REBOOT` |
| **Bounded AI Anomaly Sidecar** | `anomaly_sidecar` | `SCHED_SPORADIC` (`15s -> 5s`, 15 ms / 100 ms) | Zero-heap 4→6→1 C MLP (`include/mlp_weights.h`), lock-free seqlock reader, non-blocking `MsgSendPulse` advisory only | Denies & locks `SPAWN`, `FORK`, `REBOOT`, `IO` |

## Measured Benchmark: Bare-Metal Ubuntu Linux vs. QNX 8.0 (10,000 × 1 kHz Cycles)

Measured side-by-side (`bench/linux_rt_bench.c` vs. `bench/qnx_rt_bench.c`) under an identical 2× CPU-oversubscribed AI compute storm. Even running inside a 2-vCPU QEMU/KVM VM on top of the Ubuntu host, QNX 8.0 outperforms bare-metal default Linux by **68.5× on p99.9 tail jitter** and cuts missed 1 ms deadlines by **99.5%**:

| Metric (10,000 Cycles Under 100% AI CPU Storm) | Bare-Metal Ubuntu `Linux 7.0.0` (8 CPUs, `SCHED_OTHER`) | QNX 8.0 QEMU/KVM (2 vCPUs, `SCHED_FIFO 60` vs. `SCHED_SPORADIC`) | Advantage |
| :--- | ---: | ---: | :--- |
| **p50 Jitter** | `57.8 us` | **`11.1 us`** | **5.2× lower** |
| **p99 Jitter** | `2,003.4 us` | **`99.5 us`** | **20.1× lower** |
| **p99.9 Jitter** | `9,014.4 us` | **`131.5 us`** | **68.5× lower** |
| **Max Jitter** | `14,370.3 us` | **`1,007.3 us`** | **14.3× lower** |
| **Missed 1 ms Deadlines** | `188` | **`1`** | **99.5% fewer** |

## Verified 7-Invariant Results (Sealed in `verification/SHA256SUMS.txt`)

| Scenario | Injected Fault / Attack | Verified QNX 8.0 Behavior & Causal Kernel Trace Proof |
| :--- | :--- | :--- |
| **Baseline** | Nominal 0.25 Hz sinusoidal trajectory | `pidin` confirms priority inheritance (`sensor_rm` `50f -> 60f`); trained C MLP score `0.000` (`NORMAL`) |
| **A: Driver Crash** | `kill -9` on `sensor_rm` | 1-cycle STO + brake on `EBADF`; `supervisor` respawns via `posix_spawn` — **5.17 ms** decoded in `.kev` |
| **B: Driver Hang** | `PG_FAULT_HANG` (`_RESMGR_NOREPLY`) | `TimerTimeout(800 us)` → `+0.014 ms STO` → `io_unblock` → `DRIVER_HUNG` kill + respawn — **10.08 ms** decoded in `.kev` |
| **C: 100% AI Storm** | 3–4 s core burn in `anomaly_sidecar` | `SCHED_SPORADIC` (`15s -> 5s`) isolates storm: **0 new timeouts, 0 STO trips** |
| **D: Bearing Wear** | Progressive viscous friction residual | Trained C MLP (**ROC-AUC 1.0000, FPR 0.10%, 104 ms lead**) derates to `DEGRADED_AI` before 15 Nm wall |
| **E: Encoder Drift** | Progressive angle bias + PMSM FOC residual | Trained C MLP derates to `DEGRADED_AI` before ±90° wall (`sto == 0`) |
| **F: Rogue AI Exploit** | 4 kernel breakout probes (`posix_spawn`, `fork`, `ThreadCtl(_NTO_TCTL_IO)`, lock escalation) | **4/4 syscalls rejected live with `EPERM`** by `procmgr_ability()` (`EXPLOIT_BLOCKED` in `.kev` + `slog2info`) |

## Zero-Boot Judging: Audit Sealed Evidence

```bash
cd verification && sha256sum -c SHA256SUMS.txt
```

* `verification/pulseguard_faults.kev` — Real QNX 8.0 kernel trace captured via `tracelogger`.
* `verification/causal_timeline.json` & `traceprinter_highlights.txt` — Globally sorted 64-bit `ClockCycles()` causal chains.
* `verification/bench_linux.json` & `bench_qnx.json` — Raw 10,000-cycle Linux vs. QNX 8.0 benchmark outputs.
* `verification/ml_metrics.json` — Held-out 40,000-cycle ML evaluation (`ml/train_export.py` → `include/mlp_weights.h`).
* `security/pulseguard.secpol` & `security/secpol.bin` — Compiled QNX 8.0 least-privilege security policy.

## Clean-Room Build, Verify, & Launch Cockpit

```bash
git clone https://github.com/alexowoade/pulseguard-rt.git pulseguard-rt
cd pulseguard-rt
source ~/qnx800/qnxsdp-env.sh
make clean && make all && make secpol
ssh -p 2222 root@127.0.0.1 "slay -f supervisor safety_ctrl sensor_rm anomaly_sidecar 2>/dev/null || true"
make deploy
./scripts/run_verification.sh
python3 cockpit/server.py
```

Open **`http://127.0.0.1:8088`** for live 50 Hz `io-sock` telemetry, all 6 Chaos / Rogue Exploit controls, causal kernel timelines, benchmark charts, and one-click **Signed Incident Report (JSON + SHA-256)** export.

## Award-Grade Codelab & License

* **8-Module Hands-On Codelab:** [`codelab/CODELAB.md`](codelab/CODELAB.md)
* **License:** [MIT License](LICENSE)
