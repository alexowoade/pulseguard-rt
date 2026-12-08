# Codelab: Engineering a 1 kHz Self-Healing, Privilege-Isolated Safety Supervisor on QNX 8.0

**Target OS:** QNX Neutrino RTOS 8.0 (`x86_64` on QEMU — zero physical hardware required; `ARCH=aarch64le` portable to Raspberry Pi 4/5)  
**Estimated Time:** 60 minutes  
**Audience:** Embedded C, Robotics, Automotive, and Medical Systems Engineers  
**Repository:** `https://github.com/alexowoade/pulseguard-rt`

---

## What You Will Build & Prove

You will build **PulseGuard-RT**, a deterministic four-process safety supervisor governing an **ISO/TS 15066** force-limited surgical / cobotic robotic joint ($\pm 90^\circ$ wall, $2.50	ext{ rad/s}$ velocity ceiling, $\pm 15.0	ext{ Nm}$ contact torque limit). By the end of Module 8, your QNX 8.0 target will quantitatively prove **7 runtime invariants** backed by a SHA-256-sealed `.kev` kernel trace:

1. **Driver `SIGKILL` Crash Recovery:** 1-cycle Safe Torque Off (STO) + mechanical brake clamp on `EBADF`, with automatic user-space respawn in **3–6 ms** and zero OS reboot.
2. **Deadlocked IPC Unblocking:** `TimerTimeout(800 us)` + `io_unblock` recovers a hung sensor driver in **8–9 ms**.
3. **100% AI CPU Storm Isolation:** `SCHED_SPORADIC` (`15s -> 5s`) cuts 1 ms missed deadlines by **99.5%** vs. bare-metal Ubuntu Linux (`1` vs. `188` across 10,000 cycles) and reduces p99.9 tail jitter **68×** (`131.5 us` vs. `9,014.4 us`).
4. **Live Kernel Breakout Containment:** 4/4 rogue syscalls (`posix_spawn`, `fork`, `ThreadCtl(_NTO_TCTL_IO)`, and ability lock escalation) blocked live with `EPERM` via `procmgr_ability()` + compiled `secpol.bin`.
5. **Pre-Ceiling Physics-Informed AI Advisory:** Zero-heap static 4→6→1 C MLP trained on 50,000 simulated cycles (**ROC-AUC 1.0000**, **0.10% FPR**, **104.0 ms** early warning) catches bearing wear and encoder drift before hitting the 15.0 Nm ceiling.

---

## System Architecture & IPC Topology

```mermaid
flowchart LR
    subgraph QNX["QNX Neutrino RTOS 8.0 Microkernel (4 Isolated Address Spaces)"]
        SUP["supervisor (SCHED_FIFO 40f)<br/>Exclusive PROCMGR_AID_SPAWN"]
        CTRL["safety_ctrl (SCHED_FIFO 60f)<br/>1 kHz SIGEV_PULSE + TimerTimeout(800 us)<br/>DENY+LOCK: SPAWN, FORK, REBOOT, IO"]
        DRV["sensor_rm (50f -> 60f via PI)<br/>/dev/pulseguard/sensor<br/>io_read / io_devctl / io_unblock"]
        AI["anomaly_sidecar (SCHED_SPORADIC 15s->5s)<br/>Static 4-6-1 C MLP (Zero Heap)<br/>DENY+LOCK: SPAWN, FORK, REBOOT, IO"]
        SHM[("/pulseguard_state<br/>Lock-Free Seqlock SHM")]
    end

    CTRL <-->|"MsgSendv / MsgReplyv (PI 60f)"| DRV
    CTRL -->|"Non-blocking PG_PULSE_DRIVER_HUNG"| SUP
    SUP -.->|"waitpid() + posix_spawn()"| DRV
    CTRL -->|"1 kHz Seqlock Write"| SHM
    SHM -->|"50 Hz Non-Blocking Read"| AI
    AI -->|"Advisory PG_PULSE_AI_ADVISORY"| CTRL
    CTRL -->|"io-sock UDP 9001 (MSG_DONTWAIT)"| HOST["Host Operator Cockpit (Browser + SSE)"]
```

### Causal Fault-Recovery Sequence (`SIGKILL` vs. `HANG`)

```mermaid
sequenceDiagram
    participant Ctrl as safety_ctrl (60f)
    participant Drv as sensor_rm (50f->60f)
    participant Kern as QNX 8.0 Microkernel
    participant Sup as supervisor (40f)

    Note over Ctrl,Drv: Nominal 1 kHz Cycle
    Ctrl->>Drv: TimerTimeout(800 us) + MsgSendv(PG_DCMD_STEP_AND_READ)
    Drv-->>Ctrl: MsgReplyv(angle, vel, measured_torque)

    Note over Drv: Fault Injected: Driver Deadlocks (_RESMGR_NOREPLY)
    Ctrl->>Drv: TimerTimeout(800 us) + MsgSendv(...)
    Kern-->>Drv: Deliver io_unblock pulse at +800 us
    Kern-->>Ctrl: Return ETIMEDOUT
    Ctrl->>Ctrl: Latch STO + Spring Brake in 1 cycle + TraceEvent(102,103)
    Ctrl->>Sup: MsgSendPulse(PG_PULSE_DRIVER_HUNG, drv_pid)
    Sup->>Kern: kill(drv_pid, SIGKILL) -> waitpid()
    Sup->>Drv: posix_spawn("/data/pulseguard/bin/sensor_rm")
    Ctrl->>Drv: Re-open /dev/pulseguard/sensor + slew-limited bumpless transfer
    Note over Ctrl,Drv: Recovered to NORMAL in 8-9 ms (Zero OS Reboot)
```

---

## Module 1: Lean QNX 8.0 QEMU Setup on an 8 GB RAM Laptop

Full SDP installations pull multi-gigabyte BSPs you do not need for x86_64 QEMU work.

### 1.1 Install Minimal Runtime Packages via `-unmanaged` Mode

> **Real-World Gotcha #1 (`-unmanaged` dependencies):** QNX Software Center's `-unmanaged` flag skips automatic dependency resolution, and `.group` meta-packages install zero files on their own. Pass bare package IDs (no `=version` suffix) and always include runtime siblings: `fs.qnx6fs`, `pci.server`, `security.secpol`, `security.secpol.support`, `os_services.libjson`, `os_services.libqh`, `tools.cpp`, and `toybox`.

Core runtime packages required for this lab:
* **Kernel & filesystem:** `microkernel.core`, `microkernel.support`, `microkernel.slogger2`, `microkernel.libslog2`, `microkernel.tools` (`tracelogger`), `fs.base`, `fs.cam`, `fs.qnx6fs`, `fs.notify`, `fs.utils`, `devb-eide`, `toybox`
* **PCI, networking (`io-sock`), & SSH:** `pci.server`, `pci.lib`, `pci.lib_hw_common`, `pci.capabilities`, `net.iosock`, `net.devspci`, `net.dhcp`, `net.utils`, `net.openSSH`, `security.pam`, `security.crypto.openssl3`, `security.random`
* **Security policies:** `security.secpol`, `security.secpol.support` (plus host `secpolcompile`)

### 1.2 Build & Boot the Compact QEMU Target

```bash
mkdir -p ~/qnx800/images/pulseguard-qemu && cd ~/qnx800/images/pulseguard-qemu
source ~/qnx800/qnxsdp-env.sh

mkqnximage --noprompt --type=qemu --arch=x86_64 --hostname=pulseguard \
  --data-size=256 --data-inodes=24000 \
  --ssh-ident="$HOME/.ssh/id_ed25519.pub" --build
```

> **Real-World Gotcha #2 (Stale `output/` cache):** If you install a missing package later, run `rm -rf output/*` before running `mkqnximage --build`. Otherwise cached `output/build/*.build` files retain unresolved `__LIBSLOG2__` / `__LIBSOCKET__` tokens.

Boot directly from `output/disk-qemu.vmdk` (**never** pass `-kernel ifs.bin` on x86_64):

```bash
qemu-system-x86_64 --enable-kvm -cpu host -smp 2 -m 1024M -nographic \
  -drive file=output/disk-qemu.vmdk,format=vmdk,if=ide,id=drv0 \
  -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
  -netdev user,id=net0,hostfwd=tcp::2222-:22,hostfwd=tcp::8080-:8080 \
  -device virtio-net-pci,netdev=net0
```

> **Real-World Gotcha #3 (QEMU SLIRP outbound UDP):** Do **not** add `hostfwd=udp::9001-:9001` when your QNX guest streams outbound UDP to the host (`10.0.2.2:9001`). QEMU SLIRP routes guest-to-host UDP automatically; `hostfwd` occupies port `9001` on the host and blocks your Python receiver.

**Checkpoint 1 (Verify target identity & tracing tools):**
```bash
ssh -p 2222 root@127.0.0.1 "uname -a && pidin info && which tracelogger slog2info"
```
*Expected output:* `QNX pulseguard 8.0.0 ... x86pc x86_64`, `2 CPUs`, `/system/bin/tracelogger`, `/proc/boot/slog2info`.

---

## Module 2: Writing a Fault-Injectable QNX 8.0 Resource Manager (`src/sensor_rm.c`)

In QNX, hardware drivers live in isolated user-space processes attached to the pathname namespace via `resmgr_attach()`.

> **Real-World Gotcha #4 (Header ordering):** Always `#include <sys/iofunc.h>` **before** `#include <sys/dispatch.h>`. Reversing them leaves `RESMGR_OCB_T` typed as `void`, breaking `ocb->offset` compilation.

Three handlers make `/dev/pulseguard/sensor` both inspectable and deadlock-safe:
* **`io_read`:** Formats live joint telemetry as plain text so operators can run `cat /dev/pulseguard/sensor` straight from a QNX shell.
* **`io_devctl` (`PG_DCMD_STEP_AND_READ`):** Applies motor torque or spring-brake clamping to the 1 kHz rigid-body plant ($J = 0.18	ext{ kg}\cdot	ext{m}^2$, $b = 0.45$, $mgl = 2.20	ext{ Nm}$) and replies with measured angle, velocity, and torque in one synchronous message pass.
* **`io_unblock`:** When `PG_FAULT_HANG` simulates a deadlocked bus driver by returning `_RESMGR_NOREPLY`, the QNX microkernel delivers an unblock pulse to `io_unblock` as soon as the client's `TimerTimeout` expires:

```c
static int io_unblock(resmgr_context_t *ctp, io_pulse_t *msg, RESMGR_OCB_T *ocb) {
    if (g_hung_rcvid == ctp->rcvid) {
        g_hung_rcvid = 0;
        MsgError(ctp->rcvid, ETIMEDOUT);
        return _RESMGR_NOREPLY;
    }
    return iofunc_unblock_default(ctp, msg, ocb);
}
```

---

## Module 3: 1 kHz Hard Real-Time Safety Controller (`src/safety_ctrl.c`)

`safety_ctrl` runs at `SCHED_FIFO` priority `60`, woken every `1.000 ms` by a `CLOCK_MONOTONIC` timer delivering `PG_PULSE_TIMER_TICK` via `SIGEV_PULSE_INIT`.

### Deterministic Sub-Cycle Deadlock Guard (`TimerTimeout`)

Every driver transaction is bounded strictly below the 1,000 µs loop period:

```c
uint64_t timeout_ns = 800000ULL; /* 800 us < 1000 us cycle budget */
TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY,
             NULL, &timeout_ns, NULL);
long rc = MsgSendv(sensor_fd, siov, 2, riov, 2);
```

1. **Automatic Priority Inheritance:** While `sensor_rm` processes `MsgSendv`, the microkernel boosts its effective priority from `50f` to `60f` automatically (visible live in `pidin`).
2. **1-Cycle Fail-Safe & Bumpless Recovery:** Any `EBADF` (`SIGKILL`), `ETIMEDOUT` (`HANG`), or ISO/TS 15066 limit breach latches `sto_active = 1` immediately and logs `TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_STO_ENGAGED, ...)`. After respawn, `ref_angle` snaps to the measured joint angle and slews at `0.0012 rad/ms` so re-entry never causes a step-response velocity overshoot.
3. **Zero-Blocking Output:** Snapshots are written to `/pulseguard_state` via a lock-free seqlock, and 50 Hz telemetry uses `sendto(..., MSG_DONTWAIT, ...)` over `io-sock`.

---

## Module 4: Least-Privilege Isolation (`procmgr_ability`, `secpol.bin`, & Live Exploit Test)

Defense-in-depth combines **irreversible runtime ability locking** with a **compiled QNX 8.0 security policy (`security/pulseguard.secpol` → `security/secpol.bin`)**.

### 4.1 Runtime Ability Locking (All Non-Supervisor Processes)

```c
procmgr_ability(0,
    PROCMGR_ADN_ROOT    | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_SPAWN,
    PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_SPAWN,
    PROCMGR_ADN_ROOT    | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_FORK,
    PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_FORK,
    PROCMGR_ADN_ROOT    | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_REBOOT,
    PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_REBOOT,
    PROCMGR_ADN_ROOT    | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_IO,
    PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_IO,
    PROCMGR_AID_EOL);
```

### 4.2 Compiling the QNX 8.0 Security Policy (`secpolcompile`)

`security/pulseguard.secpol` defines four explicit security types (`pg_supervisor_t`, `pg_safety_ctrl_t`, `pg_sensor_rm_t`, `pg_sidecar_t`), ensuring `pg_sidecar_t` cannot even connect to `pg_sensor_rm_t`'s IPC channel:

```bash
source ~/qnx800/qnxsdp-env.sh
make secpol   # runs: secpolcompile -o security/secpol.bin security/pulseguard.secpol
```

### 4.3 Live 4-Probe Kernel Containment Verification

Triggering `/data/pulseguard/bin/fault_inject exploit` forces `anomaly_sidecar` to attempt `posix_spawn("/bin/sh")`, `fork()`, `ThreadCtl(_NTO_TCTL_IO, 0)`, and a `procmgr_ability(ALLOW | IO)` lock-escalation attempt.

**Checkpoint 2 (Verify 4/4 `EPERM` containment in `slog2info`):**
```bash
ssh -p 2222 root@127.0.0.1 "slog2info | grep -E 'procmgr_ability|ROGUE EXPLOIT' | tail -n 8"
```
*Expected output:*
`anomaly_sidecar[...] ROGUE EXPLOIT CONTAINED: 4/4 EPERM (spawn=1 fork=1 io=1 lock_esc=1)`

---

## Module 5: Reproducible Physics-Informed ML & `SCHED_SPORADIC` Containment

AI anomaly detection never belongs inside a hard real-time control loop. `ml/train_export.py` simulates **50,000 training** and **40,000 held-out** 1 kHz ISO/TS 15066 cycles across nominal motion, bearing wear, encoder drift, and friction spikes, trains a 4→6→1 `tanh`/`sigmoid` MLP, and emits zero-heap static C arrays into `include/mlp_weights.h`.

```bash
python3 ml/train_export.py
```

**Verified Held-Out Metrics (`verification/ml_metrics.json`):**
* **ROC-AUC:** `1.0000` | **Precision:** `99.9%` | **Recall:** `99.29%` | **False Positive Rate:** `0.10%` (`1 / 1,009`)
* **Mean Trigger Torque:** `3.29 Nm` (vs. `15.0 Nm` wall) | **Mean Lead Time Before 12 Nm:** `104.0 ms`

At runtime, `anomaly_sidecar` executes under `SCHED_SPORADIC` (`prio 15 -> 5`, `15 ms` budget per `100 ms` replenishment) and has advisory-only pulse privileges (`PG_PULSE_AI_ADVISORY`).

---

## Module 6: Autonomous Self-Healing Supervisor & Boot Integration (`src/supervisor.c`)

`supervisor` is the only process holding `PROCMGR_AID_SPAWN`. It launches all peers via `posix_spawn()`, catches `SIGKILL` exits immediately via `waitpid(-1, &status, 0)`, and runs a dedicated pulse-receiver thread for `PG_PULSE_DRIVER_HUNG` to kill and respawn deadlocked drivers.

> **Real-World Gotcha #5 (POSIX thread signal delivery):** Mask `SIGINT`/`SIGTERM` using `pthread_sigmask(SIG_BLOCK, ...)` **before** creating the pulse-listener thread, then unmask in `main()` with `sigaction(..., sa_flags = 0)`. Otherwise the helper thread absorbs `SIGTERM` and `main()` stays blocked in `waitpid()`.

To boot PulseGuard-RT autonomously on power-up like an embedded medical appliance, drop `scripts/post_start.custom` into your `mkqnximage` project at `local/snippets/post_start.custom` before building (which integrates into `/system/etc/startup/post_startup.sh`).

---

## Module 7: Measured Benchmark — Bare-Metal Ubuntu Linux vs. QNX 8.0

Run the identical 10,000-cycle 1 kHz rigid-body loop + 2× CPU oversubscription storm on both OSes:

```bash
gcc -O2 bench/linux_rt_bench.c -o bench/linux_rt_bench -lpthread -lm
./bench/linux_rt_bench | tee verification/bench_linux.json

source ~/qnx800/qnxsdp-env.sh
qcc -Vgcc_ntox86_64 -O2 -D_QNX_SOURCE bench/qnx_rt_bench.c -o bench/qnx_rt_bench -lm
scp -P 2222 bench/qnx_rt_bench root@127.0.0.1:/data/pulseguard/bin/
ssh -p 2222 root@127.0.0.1 "/data/pulseguard/bin/qnx_rt_bench" | tee verification/bench_qnx.json
```

| Metric (10,000 × 1 kHz Cycles Under 100% AI CPU Storm) | Bare-Metal Ubuntu `Linux 7.0.0` (8 CPUs, `SCHED_OTHER`) | QNX 8.0 QEMU/KVM (2 vCPUs, `SCHED_FIFO 60` vs. `SCHED_SPORADIC`) | Advantage |
| :--- | ---: | ---: | :--- |
| **p50 Jitter** | `57.8 us` | **`11.1 us`** | **5.2× lower** |
| **p99 Jitter** | `2,003.4 us` | **`99.5 us`** | **20.1× lower** |
| **p99.9 Jitter** | `9,014.4 us` | **`131.5 us`** | **68.5× lower** |
| **Max Jitter** | `14,370.3 us` | **`1,007.3 us`** | **14.3× lower** |
| **Missed 1 ms Deadlines** | `188` | **`1`** | **99.5% reduction** |

---

## Module 8: End-to-End 7-Invariant Verification, Kernel Tracing, & Live Cockpit

> **Real-World Gotcha #6 (`ETXTBSY` on QNX `scp`):** QNX locks active executable binaries against overwriting. Always `slay -f` running binaries before running `make deploy`.

```bash
source ~/qnx800/qnxsdp-env.sh
make clean && make all && make secpol
ssh -p 2222 root@127.0.0.1 "slay -f supervisor safety_ctrl sensor_rm anomaly_sidecar 2>/dev/null || true"
make deploy
./scripts/run_verification.sh
python3 cockpit/server.py
```

* `./scripts/run_verification.sh` captures an 8-second real `.kev` kernel trace via `tracelogger`, decodes exact `ClockCycles()` causal chains via `traceprinter`, asserts all **7 safety & security invariants (`[PASS]`)**, and seals `verification/SHA256SUMS.txt`.
* Open **`http://127.0.0.1:8088`** to view live 50 Hz `io-sock` kinematics, trigger all 6 Chaos / Rogue Exploit attacks, inspect causal kernel timelines, and export a SHA-256 **Signed Incident Report**.

### Porting to Raspberry Pi 4 / 5 (ARM64)

The `Makefile` is arch-parameterized (`ARCH ?= x86_64`). With the `aarch64le` SDP toolchain installed, compile the exact same C codebase unmodified for a Raspberry Pi 4/5 QNX 8.0 Quick Start Image via:

```bash
make clean && make ARCH=aarch64le all
```
