# Codelab: Building a 1 kHz Self-Healing Safety Supervisor on QNX 8.0

**Target Platform:** QNX Neutrino RTOS 8.0 (`x86_64` on QEMU - zero physical hardware required)
**Estimated Time:** 45-60 minutes
**Level:** Intermediate Systems / Embedded C
**What You Will Build:** **PulseGuard-RT**, a 4-process, memory-isolated safety supervisor for an ISO/TS 15066 force-limited cobotic joint that survives `SIGKILL` crashes, deadlocked IPC replies, and 100% AI CPU storms, verified with real `.kev` kernel traces (`tracelogger` + `traceprinter`).

## Learning Objectives

1. Install a minimal QNX SDP 8.0 runtime on an 8 GB RAM laptop via QNX Software Center `-unmanaged` mode and build a lean `mkqnximage` QEMU target.
2. Build a QNX 8.0 Resource Manager (`/dev/pulseguard/sensor`) with `io_read`, `io_devctl`, and `io_unblock`.
3. Implement a 1 kHz `SCHED_FIFO` safety loop using `SIGEV_PULSE`, `MsgReceivev`/`MsgSendv`, `ClockCycles()`, and an 800 us `TimerTimeout()` deadlock guard.
4. Enforce least-privilege sandboxing with `procmgr_ability()` so only the Supervisor can respawn failed services.
5. Contain an on-target static C ML sidecar with `SCHED_SPORADIC` so a 100% CPU storm cannot disturb the 1 kHz loop.
6. Verify every invariant quantitatively using `TraceEvent()`, `tracelogger`, `traceprinter`, and `slog2info`.

## Step 1: Lean QNX 8.0 Setup & QEMU Bring-Up

> **Gotcha (`-unmanaged` mode):** `-unmanaged` skips dependency resolution and `.group` meta-packages install zero files. Pass bare package IDs (no `=version` suffix) and explicitly include runtime siblings (`fs.qnx6fs`, `pci.server`, `security.secpol`, `os_services.libjson`, `os_services.libqh`, `tools.cpp`, and `toybox`).

Build the compact QEMU image:

```bash
mkdir -p ~/qnx800/images/pulseguard-qemu && cd ~/qnx800/images/pulseguard-qemu
source ~/qnx800/qnxsdp-env.sh
mkqnximage --noprompt --type=qemu --arch=x86_64 --hostname=pulseguard   --data-size=256 --data-inodes=24000   --ssh-ident="$HOME/.ssh/id_ed25519.pub" --build
```

> **Rebuild Tip:** If you add missing packages later, run `rm -rf output/*` before rebuilding so `mkqnximage` refreshes cached `__LIB*__` entries.

Boot directly from `output/disk-qemu.vmdk` (do not pass `-kernel ifs.bin` on x86_64):

```bash
qemu-system-x86_64 --enable-kvm -cpu host -smp 2 -m 1024M -nographic   -drive file=output/disk-qemu.vmdk,format=vmdk,if=ide,id=drv0   -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0   -netdev user,id=net0,hostfwd=tcp::2222-:22,hostfwd=tcp::8080-:8080   -device virtio-net-pci,netdev=net0
```

> **Networking Tip:** Leave outbound UDP port `9001` out of `hostfwd` — QEMU SLIRP routes guest-to-host UDP (`10.0.2.2:9001`) automatically, whereas `hostfwd` binds the host port and collides with your receiver.

**Checkpoint 1:**

```bash
ssh -p 2222 root@127.0.0.1 "uname -a && pidin info && which tracelogger slog2info"
```

## Step 2: Sensor Resource Manager (`src/sensor_rm.c`)

* **Header Order Gotcha:** Always `#include <sys/iofunc.h>` before `#include <sys/dispatch.h>`, otherwise `RESMGR_OCB_T` defaults to `void` and `ocb->offset` fails to compile.
* **`io_read`:** Lets operators inspect live state directly via `cat /dev/pulseguard/sensor`.
* **`io_devctl` (`PG_DCMD_STEP_AND_READ`):** Exchanges torque commands and rigid-body joint states atomically.
* **`io_unblock`:** When `PG_FAULT_HANG` parks a client `rcvid`, `safety_ctrl`'s 800 us `TimerTimeout` fires and the kernel invokes `io_unblock`, which replies `MsgError(ctp->rcvid, ETIMEDOUT)` cleanly.

## Step 3: 1 kHz Safety Controller (`src/safety_ctrl.c`)

* Runs at `SCHED_FIFO` prio `60`, woken every 1.000 ms by a `CLOCK_MONOTONIC` `SIGEV_PULSE` timer in `MsgReceivev()`.
* Wraps every `MsgSendv()` to `sensor_rm` with `TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &timeout_ns, NULL)` (`800000 ns`).
* Priority inheritance boosts `sensor_rm` from `50f` to `60f` automatically during IPC (verifiable live via `pidin`).
* Any IPC fault or ISO/TS 15066 limit breach latches `sto_active = 1` in 1 cycle; recovery uses a slew-limited bumpless transfer (`0.0012 rad/ms`) to prevent velocity overshoot.

## Step 4: Privilege Isolation (`procmgr_ability`)

`sensor_rm`, `safety_ctrl`, and `anomaly_sidecar` irrevocably lock out `PROCMGR_AID_SPAWN`, `FORK`, and `REBOOT` via `PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK`. Only `supervisor` retains `PROCMGR_AID_SPAWN`.

**Checkpoint 2:**

```bash
ssh -p 2222 root@127.0.0.1 "slog2info | grep procmgr_ability | tail -n 8"
```

## Step 5: Sandboxed AI Sidecar (`src/anomaly_sidecar.c`) & Supervisor (`src/supervisor.c`)

* `anomaly_sidecar` runs a static 4-6-1 C MLP (zero heap) over a lock-free seqlock shared-memory snapshot, sending only non-blocking `PG_PULSE_AI_ADVISORY` pulses. `SCHED_SPORADIC` (`15s -> 5s`, 15 ms / 100 ms budget) contains a 100% CPU storm without disturbing `safety_ctrl`.
* `supervisor` spawns peers via `posix_spawn()`, catches `SIGKILL` via `waitpid()`, and terminates hung drivers upon receiving `PG_PULSE_DRIVER_HUNG`. Mask `SIGINT`/`SIGTERM` in helper threads via `pthread_sigmask` so `SIGTERM` cleanly interrupts `main()`'s `waitpid()`.

## Step 6: Automated Verification & Live Cockpit

```bash
source ~/qnx800/qnxsdp-env.sh
make all
ssh -p 2222 root@127.0.0.1 "slay -f supervisor safety_ctrl sensor_rm anomaly_sidecar 2>/dev/null || true"
make deploy
./scripts/run_verification.sh
python3 cockpit/server.py
```

`./scripts/run_verification.sh` captures `verification/pulseguard_faults.kev`, decodes it with `traceprinter`, asserts all 6 invariants (`[PASS]`), and seals `verification/SHA256SUMS.txt`. Open `http://127.0.0.1:8088` for live 50 Hz `io-sock` telemetry and one-click Chaos injection.

## Going Further

Change `qcc -Vgcc_ntox86_64` to `qcc -Vgcc_ntoaarch64le` in `Makefile` to run the exact same C codebase unmodified on a Raspberry Pi 4/5 QNX 8.0 Quick Start Image.
