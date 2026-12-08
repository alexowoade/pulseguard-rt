# PulseGuard-RT - 1 kHz Self-Healing Microkernel Safety Supervisor for QNX 8.0

**PulseGuard-RT** is a deterministic, four-process safety supervisor built natively for **QNX Neutrino RTOS 8.0 (x86_64)** targeting a force-limited surgical / cobotic robotic joint governed by **ISO/TS 15066** limits (+/-90 deg position wall, 2.50 rad/s velocity ceiling, +/-15.0 Nm contact torque limit).

Rather than running drivers, safety logic, and AI anomaly detection inside a shared address space or kernel space, PulseGuard-RT splits them into **four memory-isolated user-space processes** communicating via QNX message passing, non-blocking pulses, and a lock-free seqlock shared-memory snapshot. When a sensor driver crashes (`SIGKILL`) or deadlocks (`HANG`), the 1 kHz safety controller latches **Safe Torque Off (STO) + mechanical brake clamp** in a single cycle and recovers bumplessly in **3-9 ms** without rebooting the OS.

## Architecture & QNX 8.0 Primitives

| Process | Binary | Scheduling | QNX 8.0 Primitives | Privilege Boundary (`procmgr_ability`) |
| :--- | :--- | :--- | :--- | :--- |
| **1 kHz Safety Controller** | `safety_ctrl` | `SCHED_FIFO` prio `60` | `SIGEV_PULSE` 1 ms `CLOCK_MONOTONIC`, `MsgReceivev`, `MsgSendv`, `TimerTimeout(800 us)`, `ClockCycles()`, `TraceEvent()`, `slog2f()`, `io-sock` UDP `9001` | Denies & locks `SPAWN`, `FORK`, `REBOOT` |
| **Sensor Resource Manager** | `sensor_rm` | `SCHED_FIFO` prio `50` (boosted to `60f` via PI) | `dispatch_create`, `resmgr_attach("/dev/pulseguard/sensor")`, `io_read`, `io_devctl`, `io_unblock`, `slog2f()` | Denies & locks `SPAWN`, `FORK`, `REBOOT` |
| **Fault-Recovery Supervisor** | `supervisor` | `SCHED_FIFO` prio `40` | `posix_spawn()`, event-driven `waitpid()`, `name_attach`, `MsgReceivePulse` (`PG_PULSE_DRIVER_HUNG`) | **Exclusive `SPAWN` right**; denies & locks `REBOOT` |
| **Bounded AI Anomaly Sidecar** | `anomaly_sidecar` | `SCHED_SPORADIC` (`15s` -> `5s`, 15 ms / 100 ms) | Static 4-6-1 C MLP (zero heap), lock-free seqlock reader, non-blocking `MsgSendPulse` advisory only | Denies & locks `SPAWN`, `FORK`, `REBOOT` |

## Verified Results (QNX 8.0.0 x86_64 QEMU Target)

Verified automatically by `./scripts/run_verification.sh` on `QNX pulseguard 8.0.0 x86pc x86_64` (2 vCPUs, 1 GB RAM) with real `.kev` kernel traces decoded by `traceprinter` and sealed in `verification/SHA256SUMS.txt`.

| Scenario | Injected Fault | Verified QNX 8.0 Behavior | Measured Result |
| :--- | :--- | :--- | :--- |
| **Baseline** | Nominal 0.25 Hz sinusoidal trajectory | `pidin` confirms priority inheritance (`sensor_rm` `50f -> 60f`) | `0.0-58 us` typical jitter; AI score `0.109` (`NORMAL`) |
| **A: Driver Crash** | `kill -9` on `sensor_rm` | 1-cycle `STO + BRAKE` on `EBADF`; `supervisor` catches exit via `waitpid`, respawns via `posix_spawn` | **3.02-5.99 ms** recovery (`respawns == 1`) |
| **B: Driver Hang** | `PG_FAULT_HANG` (withheld reply) | `TimerTimeout(800 us)` returns `ETIMEDOUT`; kernel triggers `io_unblock`; `DRIVER_HUNG` kills & respawns | **8.10-8.93 ms** recovery (`to == 1`) |
| **C: AI CPU Storm** | 3-4 s continuous burn in `anomaly_sidecar` | `SCHED_SPORADIC` drops sidecar prio `15 -> 5` after 15 ms; `safety_ctrl` (`60f`) preempts cleanly | **0 new timeouts, 0 STO trips** |
| **D: Bearing Wear** | Progressive viscous friction residual | Static C MLP detects residual before 15.0 Nm ceiling; sends advisory pulse | Derates to `DEGRADED_AI` at **7.86-7.96 Nm** (`ai = 0.78 -> 0.999`) |
| **E: Encoder Drift** | Progressive bias + PMSM FOC residual | Static C MLP detects commutation residual before +/-90 deg wall | Derates to `DEGRADED_AI` at **7.40 Nm / -0.716 rad** (`sto == 0`) |

## QNX 8.0 Microkernel vs. Monolithic Linux Failure Modes

| Failure Mode | Monolithic Linux (Kernel Driver + Userspace App) | PulseGuard-RT on QNX 8.0 Microkernel |
| :--- | :--- | :--- |
| **Driver crash (`SIGKILL` / fault)** | Kernel-space driver bug triggers Oops/Panic, taking down the safety controller until full OS reboot (seconds). | `sensor_rm` runs in isolated user space. `safety_ctrl` sees `EBADF` in 1 cycle, clamps STO, and `supervisor` respawns it in **3-6 ms**. |
| **Deadlocked driver IPC** | Uninterruptible `D`-state sleep inside kernel `ioctl()` cannot time out cleanly; loop stalls until hardware watchdog reboot. | `TimerTimeout(800 us)` unblocks `MsgSendv()` on `ETIMEDOUT`, invokes `io_unblock`, clamps STO, and respawns in **8-9 ms**. |
| **Priority inversion** | Standard mutexes/IPC without explicit PI configuration allow medium-priority work to starve the control loop. | Native QNX synchronous IPC automatically propagates priority (`60f -> 60f`), verified live via `pidin`. |
| **Runaway AI CPU storm** | CFS/EEVDF grants CPU slices to compute threads unless `PREEMPT_RT` + cgroups + CPU isolation are manually tuned. | `anomaly_sidecar` is hard-capped via `SCHED_SPORADIC` (`15s -> 5s`) strictly below `safety_ctrl` (`60f`). |
| **Privilege escalation** | Root services hold broad capabilities unless complex SELinux/AppArmor policies are maintained. | Each binary self-locks via `procmgr_ability()` (`PROCMGR_AOP_LOCK`). Only `supervisor` retains `SPAWN`. |

## Zero-Boot Judging: Sealed Flight-Recorder Evidence

Judges can audit every claim without installing QNX SDP:

```bash
cd verification && sha256sum -c SHA256SUMS.txt
```

* `verification/pg_verify_env.txt` - `uname -a`, `pidin info`, 4-process priority snapshot, and `cat /dev/pulseguard/sensor`.
* `verification/pg_verify_report.txt` - Status snapshots across Baseline + Scenarios A-E.
* `verification/pg_verify_sup.log` - Live supervisor respawn and recovery timings (`5.99 ms`, `8.93 ms`).
* `verification/pg_slog2_dump.txt` - Structured `slogger2` audit trail (`procmgr_ability lock rc=0`).
* `verification/pulseguard_faults.kev` - Real 5.6 MB QNX 8.0 kernel trace captured via `tracelogger`.
* `verification/traceprinter_highlights.txt` - Decoded `traceprinter` kernel lifecycle and `TraceEvent()` timeline.

## Clean-Room Build & Run Guide

```bash
git clone https://github.com/alexowoade/pulseguard-rt.git pulseguard-rt
cd pulseguard-rt
source ~/qnx800/qnxsdp-env.sh
make all
ssh -p 2222 root@127.0.0.1 "slay -f supervisor safety_ctrl sensor_rm anomaly_sidecar 2>/dev/null || true"
make deploy
./scripts/run_verification.sh
python3 cockpit/server.py
```

Open **`http://127.0.0.1:8088`** to view live 50 Hz `io-sock` UDP telemetry (port `9001`), animated ISO/TS 15066 joint motion, 4-process PIDs, jitter histogram, and one-click Chaos controls.

## Step-by-Step Codelab & License

* Full hands-on build guide: **[`codelab/CODELAB.md`](codelab/CODELAB.md)**
* License: **[MIT License](LICENSE)**
