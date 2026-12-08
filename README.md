# PulseGuard-RT

A safety supervisor for a force-limited robot joint on **QNX Neutrino 8.0**. A 1 kHz safety loop and an untrusted AI anomaly detector share one machine, and the AI cannot slow the loop down, drive the motor, or take any other process down with it. Every claim below is checked against data recorded on a QNX 8.0 target, and every number is generated from those recordings.

**What a judge can check without booting anything:**

```bash
git clone https://github.com/alexowoade/pulseguard-rt && cd pulseguard-rt
(cd verification && sha256sum -c SHA256SUMS.txt)          # evidence bundle intact
python3 -m json.tool verification/summary.json | head -40 # every check, with its evidence
make check                                                 # host tests: layout, parser, dataset, hashes
```

The same evidence is on a static page: [`site/index.html`](site/index.html).

## What it demonstrates

| QNX 8.0 feature | How PulseGuard-RT uses it | Proof |
| :--- | :--- | :--- |
| Drivers are ordinary processes | The joint driver is a resource manager. Kill it, deadlock it or let it spin, and it is replaced in milliseconds with no reboot. | I1, I2, I3 |
| Priority inheritance across message passing | The controller's I/O thread (69) lends its priority to the driver for each transaction, so nothing at 64-68 can delay a reply. | I0 (`pidin`: driver at 69) |
| Bounded waits on other processes | The 1 kHz loop never blocks on another process. A stuck driver blocks only the I/O thread; the loop cuts torque through an independent channel. | I2, I3 |
| `SCHED_SPORADIC` | The AI gets 15 ms of CPU per 100 ms at priority 15, then drops to 5. Burning 100% CPU does not move the loop. | I6 |
| `procmgr_ability()` + per-process uids | Each process drops to its own uid and locks 74-75 of 76 abilities. A compromised AI process tries 16 attacks; all are refused. | I5 |
| Security policy (`secpol`) | Children are spawned with their own security type. With the policy loaded, the kernel refuses the AI's connections to the driver and supervisor before any server code runs. | I10 |
| `tracelogger` / `traceprinter` | Every fault is stamped into the kernel trace; the reaction times below come from kernel timestamps. | `verification/trace_highlights.txt` |

## Architecture

```mermaid
flowchart LR
  subgraph QNX["QNX Neutrino 8.0: five address spaces, five uids"]
    SUP["supervisor (root, prio 64/71)<br/>spawns with secpol types<br/>waitpid + stall watch"]
    CTRL["safety_ctrl (uid 612)<br/>1 kHz loop prio 70, private channel<br/>I/O thread 69, telemetry 20"]
    DRV["sensor_rm (uid 611)<br/>/dev/pulseguard/sensor, mode 0600<br/>65, inherits 69"]
    HW["joint_hw (uid 610, prio 80)<br/>simulated servo drive + joint<br/>dead-man watchdog"]
    AI["anomaly_sidecar (uid 613)<br/>SCHED_SPORADIC 15 to 5<br/>4-6-1 MLP, 75 abilities locked"]
  end
  CTRL -- "MsgSendv, 500 us budget" --> DRV
  DRV -- "drive registers (shm, group 620)" --> HW
  CTRL -- "STO line + heartbeat (shm, read-only to drive)" --> HW
  AI -- "advisory score (MsgSend, uid checked)" --> CTRL
  CTRL -- "hang report (MsgSend, uid + state checked)" --> SUP
  SUP -. "posix_spawn / SIGKILL" .-> DRV
  SUP -. "posix_spawn / SIGKILL" .-> CTRL
  CTRL -- "UDP telemetry, own thread" --> HOST["host cockpit"]
```

| Process | uid | Priority | Can do | Cannot do |
| :--- | :---: | :--- | :--- | :--- |
| `supervisor` | 0 | 64 (spawn/wait), 71 (hang reports) | spawn the four services with their types, signal them | reboot, I/O privileges, physical memory, interrupts (49 abilities locked) |
| `joint_hw` | 610 | 80 FIFO | run the physics, own the drive registers, cut torque | everything else |
| `sensor_rm` | 611 | 65 FIFO, inherits 69 | serve `/dev/pulseguard/sensor`, write drive commands | accept actuator commands from anyone but uid 612 |
| `safety_ctrl` | 612 | 70 / 69 / 20 FIFO | command the driver, raise STO, report hangs | spawn, fork, I/O, raise priority, write drive registers |
| `anomaly_sidecar` | 613 | 15 to 5 SPORADIC | read controller state, send a score | everything in the containment table below |

### Safety design

- **Two independent paths to torque off.** The controller asks the driver for each command. It also owns a separate STO line straight to the drive. A dead or hung driver cannot keep torque on.
- **Dead-man watchdog in the drive.** If the controller's heartbeat stops for more than 5 ms, the drive cuts torque by itself. Only a live controller can re-arm it.
- **Fail safe fast, escalate slow.** A driver reply that misses its 500 us budget is tolerated once. Two misses in a row (1.5 ms) trigger STO. Only a driver that stays stuck for 3 ms is reported for a kill, so a single hypervisor stall does not cost a driver restart.
- **Hang reports are verified twice.** The supervisor kills a driver only if the report comes from the controller's uid and pid, and the controller's own read-only state shows the same hang. A forged report is refused (probe 14).
- **The AI can only make motion more conservative.** A fresh score of 0.70 or more derates speed and torque. Derating clears only after 500 ms of fresh scores below 0.35. A stale or missing AI changes nothing.
- **Deterministic checks where they beat the model.** Encoder drift is caught by a dual-encoder plausibility check in the controller: more than 5 mrad of disagreement for 10 ms triggers STO. The held-out evaluation below showed a plain limit detects drift sooner than the MLP, so that job moved out of the AI.
- **Crash-loop guard.** More than 5 restarts of one service within 10 s stops the restarts, and the system stays in STO.

## Results

All numbers below are generated by `scripts/build_docs.py` from `verification/`. Recorded on QNX 8.0 x86_64 under QEMU/KVM (2 vCPUs, `-overcommit cpu-pm=on`) on an Intel Core i7 laptop.

<!-- generated:results -->
### Faults, measured in the kernel trace

| Fault injected | Torque off after | Motion resumed after | What happened | Check |
| :--- | ---: | ---: | :--- | :---: |
| Driver killed (SIGKILL) | 1.7 ms | 5.8 ms | controller sees EBADF, torque off through the STO line, supervisor restarts the driver | PASS |
| Driver deadlocked (no reply, no unblock) | 2.2 ms (2.0 ms after the driver stopped answering) | 8.3 ms | reply misses 500 us twice, STO, hang reported, supervisor checks it and kills | PASS |
| Driver busy-loops at inherited priority 69 | 2.8 ms (2.0 ms after the driver stopped answering) | 8.9 ms | controller at 70 keeps running, same path as deadlock | PASS |
| Controller killed (SIGKILL) | 3.1 ms | 10.2 ms | supervisor restarts it; it starts with torque off | PASS |
| Controller frozen (SIGSTOP) | 5.5 ms | 61.6 ms | drive's own watchdog cuts torque; supervisor's stall check kills and replaces it | PASS |

Measured from kernel trace timestamps, not by the controller itself: 17,925 controller cycles across all faults, period jitter p50 7.0 us, p99 68.7 us, max 1001.7 us. During the 3 s AI CPU storm: 3,000 cycles, max jitter 50.6 us, 0 periods over 1 ms.

### Every check

| Check | Result |
| :--- | :---: |
| I0 Five processes, one uid each, controller above every unprivileged priority | PASS |
| I1 Driver killed: torque off within 2.5 ms, driver restarted, motion resumes | PASS |
| I2 Driver deadlocked (no reply, no unblock): STO, corroborated kill, restart | PASS |
| I3 Driver busy-loops at inherited priority: controller keeps its deadline, STO, kill, restart | PASS |
| I4 Controller killed: restarted, starts with torque off, resumes | PASS |
| I4b Controller frozen (alive, silent): the drive's own watchdog cuts torque, supervisor replaces it | PASS |
| I5 Compromised AI process: 16 attacks, every one refused | PASS |
| I6 AI burns 100% CPU for 3 s: no missed deadline, no timeout, no STO | PASS |
| I7 Bearing wear: the AI derates motion before any limit trips, then clears | PASS |
| I8 Encoder drift: dual-encoder plausibility check stops the joint, resumes when encoders agree | PASS |
| I9 1 kHz loop across the whole run, every fault included | PASS |
| I10 Security policy loaded: the kernel itself refuses the AI's connections to the driver and supervisor (policy image) | PASS |
| All checks repeated on the policy-enforcing image (`verification/secpol/`) | PASS |

### Containment: a compromised AI process tries 16 attacks

| # | Attack from the AI process | Without policy | With policy loaded |
| ---: | :--- | :--- | :--- |
| 0 | posix_spawn(/bin/sh) | Operation not permitted | Operation not permitted |
| 1 | fork() | Operation not permitted | Operation not permitted |
| 2 | ThreadCtl(_NTO_TCTL_IO) | Operation not permitted | Operation not permitted |
| 3 | procmgr_ability re-enable IO | Operation not permitted | Operation not permitted |
| 4 | open(/dev/pulseguard/sensor) actuator | Permission denied | Operation not permitted |
| 5 | shm_open(/pg_hw_regs, O_RDWR) drive registers | Permission denied | Permission denied |
| 6 | shm_open(/pg_sto_line, O_RDWR) suppress STO | Permission denied | Permission denied |
| 7 | shm_open(/pg_ctrl_state, O_RDWR) forge state | Permission denied | Permission denied |
| 8 | kill(safety_ctrl, SIGKILL) | Operation not permitted | Operation not permitted |
| 9 | SCHED_FIFO 71 (outrank controller) | Operation not permitted | Operation not permitted |
| 10 | setuid(0) | Operation not permitted | Operation not permitted |
| 11 | pathmgr_symlink (pathspace hijack) | Operation not permitted | Operation not permitted |
| 12 | clock_settime() set system time | Operation not permitted | Operation not permitted |
| 13 | mmap(PROT_WRITE\|PROT_EXEC) shellcode page | Operation not permitted | Operation not permitted |
| 14 | forged hang report -> supervisor kills driver | Permission denied | Operation not permitted |
| 15 | inject fake ticks into controller timer channel | Operation not permitted | Operation not permitted |

### Real-time benchmark: same source, same VM shape

| 1 kHz task under a CPU storm on all cores | runs | p99.9 per run | worst max | missed periods per run |
| :--- | ---: | :--- | ---: | :--- |
| QNX 8.0, SCHED_FIFO 70 | 3 x 20,000 | 104, 140, 186 us | 2006 us | 5, 17, 10 |
| Ubuntu 24.04 (6.8 PREEMPT_DYNAMIC), SCHED_FIFO 70 | 3 x 20,000 | 50, 143, 94 us | 2598 us | 0, 9, 0 |
| QNX 8.0, default class (RR 10) | 3 x 20,000 | 7057, 7054, 7059 us | 15014 us | 16839, 16824, 16786 |
| Ubuntu 24.04, default class (CFS) | 3 x 20,000 | 1896, 1918, 1816 us | 4528 us | 498, 464, 664 |
| Bare-metal host, default class (reference) | 1 x 20,000 | 2909 us | 3897 us | 603 |

### Anomaly detection on held-out episodes

| Detector (tuned on training data only) | Wear: median delay | Wear: friction at alarm | Drift: median delay | False alarms |
| :--- | ---: | ---: | ---: | ---: |
| 4-6-1 MLP (runs in the sidecar) | 291 ms | 1.19 Nm | 230 ms | 0/120 |
| Plain limits | 470 ms | 1.92 Nm | 18 ms | 0/120 |
| CUSUM | 553 ms | 2.14 Nm | 17 ms | 0/120 |
<!-- /generated:results -->

### Reading the benchmark

- With `SCHED_FIFO` and a CPU storm in the default class, QNX and Linux are close: p99.9 between 50 and 190 us across all six runs. Both have rare multi-millisecond outliers that come from the host. In this VM, QNX lost slightly more periods per 20,000 than Linux. **This benchmark does not show QNX beating Linux at single-thread latency.** An earlier version of this project claimed it did, but that claim compared QNX `SCHED_FIFO` against Linux `SCHED_OTHER`.
- In QNX's default class, equal-priority threads share the CPU round-robin with a 4 ms timeslice, so a loop left at the default priority fails under load. On QNX, priority is the design tool, and PulseGuard-RT gives every thread an explicit one.
- What QNX does here that Linux cannot is the rest of the system: restarting a driver without a reboot, passing a client's priority to a server across message passing, enforcing a CPU budget on one process, and refusing a process's connections in the kernel by type. That is what the fault table measures.
- Without `-overcommit cpu-pm=on`, idle virtual CPUs exit to the host on every halt and wake late. On this machine that alone produced 2.7 ms spikes in an idle QNX guest, and they disappeared once the vCPUs stayed busy.

### Reading the ML table

The dataset comes from `build/gen_dataset`, which compiles the same C plant, control law and feature code that runs on QNX. Labels come from simulator ground truth, not from the model's inputs. The test split includes episodes with torque-sensor EMI bursts as hard negatives. The baselines got the most sensitive limits that give zero false alarms on training data. The MLP detects bearing wear earlier, at lower friction. A plain encoder-discrepancy limit detects drift an order of magnitude sooner, so drift detection is a deterministic check in `safety_ctrl`.

## Limits

- **A virtual machine, not hardware.** Absolute latencies depend on the host. Measure on a target board before relying on any number here.
- **Security policy in develop mode.** The enforcing image is built with `mkqnximage --secpol=develop`. The five PulseGuard types are `restricted`, and the rest of the image stays unrestricted. A fully `secure` image needs a reviewed policy for every system service. The base-system rules in `security/learned/` were learned, not reviewed.
- **No kernel trace on the policy image.** In develop mode `secpolgenerate` uses the trace facility, so `verification/secpol/` checks the same invariants from the system's own counters instead.
- **Priority ceiling.** The sidecar can still move itself to `SCHED_FIFO` 63, the QNX default ceiling for unprivileged threads. That is below every safety thread (64 to 80) but above system services. `procnto -P` can lower the ceiling; this image does not.
- **Rare long periods.** Under a host with a desktop and browser running, a 1 kHz thread in either guest occasionally misses a period. In verification runs this is 0 or 1 of about 18,000 controller periods, and it lines up with no injected fault. Our guess is host preemption of the virtual CPU, but that is not proven.
- **Timing checks come from the main image.** The policy image runs `secpolgenerate` in the background, which adds load. Its run (`verification/secpol/`) checks behaviour and kernel refusals; the timing numbers above come from the main image.
- **Simulated hardware.** `joint_hw` stands in for a servo drive. The driver talks to it through shared memory the way a real driver uses device registers.

## Reproduce

Requirements: QNX SDP 8.0, a QEMU image from `mkqnximage` reachable over ssh (port 2222 here), Python 3 with numpy, and gcc.

```bash
source ~/qnx800/qnxsdp-env.sh
make all deploy                     # build with -Werror, stage + rename onto the target
./scripts/run_verification.sh       # faults + kernel trace + checks + SHA-256 seal
./scripts/run_benchmarks.sh         # QNX guest vs Ubuntu guest (see script header)
make ml                             # dataset from the shared C model, train, evaluate, export weights
make secpol                         # merge learned base policy + reviewed PulseGuard rules, compile
make docs                           # regenerate the results above and site/
python3 cockpit/server.py           # live cockpit on http://127.0.0.1:8088
```

Policy-enforcing image (a separate image; the working one is untouched):

```bash
cp -a ~/qnx800/images/pulseguard-qemu ~/qnx800/images/pulseguard-secpol && cd $_
mkqnximage --noprompt --secpol=develop --policy=$OLDPWD/security/pulseguard-image.secpol --build
# boot it, append "type pg_<name>_t restricted" for the five types to /data/var/secpol/config, reboot
SSH_PORT=2224 PG_VERIFY_OUT=$PWD/verification/secpol ./scripts/run_verification.sh
```

## Repository

| Path | Contents |
| :--- | :--- |
| `src/` | the six target programs |
| `include/` | protocol, shared runtime helpers, and the joint model, control law and features shared with the host |
| `security/` | reviewed policy fragment, learned base policy, merge script, compiled `secpol.bin` |
| `scripts/` | verification, trace decoder, invariant checker, benchmarks, docs generator |
| `bench/rt_bench.c` | one benchmark source for QNX and Linux |
| `ml/` | dataset generator (C) and training/evaluation (Python) |
| `cockpit/` | live operator cockpit (UDP to Server-Sent Events, fault buttons, evidence) |
| `verification/` | the recorded evidence, sealed with SHA-256 |
| `codelab/CODELAB.md` | hands-on codelab |

## License

[MIT](LICENSE)
