# PulseGuard-RT safety case (engineering argument, not a certification)

This document links each hazard PulseGuard-RT addresses to the design measure that controls it and to the recorded evidence that the measure works. Terms follow IEC 61508, IEC 61800-5-2, ISO 13849-1, ISO 10218 and ISO/TS 15066 so a reviewer from industry can map them.

> **Scope and status.** PulseGuard-RT is a demonstrator. It runs on QNX Neutrino 8.0 (not *QNX OS for Safety*) inside a virtual machine, drives a simulated joint, and has not been assessed against any standard. No safety integrity level or performance level is claimed. The argument below shows which architectural patterns from those standards the design uses, and how each one was tested.

Evidence IDs (I0 to I10) refer to checks in [`verification/summary.json`](../verification/summary.json). The secure-image run (full security policy, `procnto -P 16`) is in [`verification/secure/summary.json`](../verification/secure/summary.json). The measured values are in the generated tables of the [README](../README.md#results).

## 1. System and safe state

- **Equipment under control:** one revolute joint of a collaborative robot. A servo drive (simulated by `joint_hw`) produces torque on command.
- **Safety function SF1, torque off:** remove motor torque and apply the holding brake. This is STO (Safe Torque Off) in IEC 61800-5-2 terms, followed by a mechanical brake.
- **Safe state:** STO active and brake applied. Every failure path below ends there. The system never "fails operational".
- **Safety function SF2, protective derating:** reduce trajectory amplitude, stiffness and torque limit while a fault is suspected but no limit has been reached. This is a speed and force reduction in the sense of power and force limiting (ISO/TS 15066).
- **Envelope limits (SF3):** |angle| ≤ 90°, |velocity| ≤ 2.5 rad/s, |torque| ≤ 15 Nm. A breach latches STO.

## 2. Hazards, measures, evidence

| # | Hazard | Cause | Measure (where in code) | Evidence | Residual risk |
| :--- | :--- | :--- | :--- | :--- | :--- |
| H1 | Torque stays on after the driver fails | Driver crash | Controller sees the IPC error and raises STO on an independent line the driver cannot block (`safety_ctrl.c`, `/pg_sto_line`) | I1 | None found in testing |
| H2 | Controller waits forever on a stuck driver, torque frozen at last value | Driver deadlock or runaway loop. `TimerTimeout` alone does not free a client whose server never handles the unblock pulse. | All driver I/O in a separate thread; the 1 kHz loop spins at most 500 us on completion, raises STO after two missed budgets (`safety_ctrl.c`) | I2, I3 | Up to 1.5 ms between the driver going silent and the STO decision, by design |
| H3 | Torque stays on after the controller fails | Controller crash or freeze | Drive-side dead-man watchdog on the controller heartbeat, latched, re-armed only by a live controller (`joint_hw.c`). Supervisor restart (`waitpid`) and stall detection (cycle counter). | I4, I4b | Torque can persist for up to the watchdog time (more than 5 ms) after a freeze |
| H4 | Safety loop misses deadlines because of other software | CPU-hungry co-located AI | AI under `SCHED_SPORADIC` budget at priority 15 then 5; every safety thread at 64 or above, outside the unprivileged range (`anomaly_sidecar.c`, `pulseguard_proto.h`) | I6, I9 | Host/hypervisor preemption in a VM (see README, Limits) |
| H5 | Untrusted software commands motion or disables protection | Compromised AI process | Own uid; 75 abilities denied and locked; device node 0600 with a uid check in `io_open`; shared objects read-only; private timer channel; uid-checked messages; kernel-enforced channel rules from the security policy; `procnto -P 16` priority ceiling | I5, I10, I11 | Without `-P`, the AI can raise itself to priority 63, still below every safety thread |
| H6 | A false fault report causes unneeded stops, or hides a real one | Forged hang report | Supervisor acts only on reports from the controller's uid and pid that match the controller's own published state (`supervisor.c`) | I5 (probe 14) | A real controller bug could report a false hang. The result is an unneeded driver restart in STO, which is safe. |
| H7 | Wear raises contact force gradually without crossing a limit | Bearing wear | AI advisory derates motion (SF2); envelope limits (SF3) remain as backstop | I7, ML evaluation | Detection delay (see ML table); the AI is not a safety function |
| H8 | Joint goes somewhere other than where the controller believes | Encoder drift | Deterministic dual-encoder plausibility check, more than 5 mrad for 10 ms raises STO (`safety_ctrl.c`) | I8 | Common-cause failure of both encoders is not covered |
| H9 | Repeated failures keep restarting a broken component | Crash loop | More than 5 restarts in 10 s: stop restarting, stay in STO (`supervisor.c`) | Exercised during development; not a recorded check | Requires an operator to recover |
| H10 | Driver restart moves the joint | Driver state lost on restart | Physics and state live in the drive, not the driver; restart re-reads position; bumpless reference (`joint_hw.c`, `pg_control_law.h`) | I1 to I4 | None found in testing |

## 3. Architectural patterns used

| Pattern | Where it comes from | PulseGuard-RT |
| :--- | :--- | :--- |
| Two independent channels to the safe state | ISO 13849-1 category 3 structure; IEC 61800-5-2 STO input separate from the command path | Command path through the driver; separate STO line straight to the drive |
| External watchdog / dead-man | IEC 61508-2 diagnostic measures (program sequence monitoring) | Drive-side heartbeat watchdog, plus the supervisor's stall check |
| Freedom from interference | IEC 61508-3 non-interference between elements of different integrity; ISO 26262-6 | Separate address spaces, uids, abilities, CPU budgets, priorities and channel rules between the AI and the safety path |
| Fail safe on detection, recover deliberately | General safe-state design | STO in the same cycle; recovery requires a live, healthy component, low velocity and re-arming |
| Diverse monitoring | IEC 61508 diverse redundancy | Deterministic limits and plausibility checks in the controller; a learned model only advises |

## 4. Why the AI is not part of any safety function

The MLP is trained on simulated data, its failure modes are statistical, and it runs in the least trusted process. It can only lower motion limits (SF2). It can never raise them, release STO, or delay a deterministic check. If the AI is stale, missing or compromised, the system behaves as it would with no AI at all. This was verified under a CPU storm (I6) and under attack (I5).

The held-out evaluation also changed the design. A plain limit on encoder discrepancy detected drift far sooner than the MLP, so drift detection became the deterministic check in H8.

## 5. What a real product would still need

- QNX OS for Safety (the certified kernel variant), and a safety manual review of every API used here.
- Real hardware: a drive with a hardware STO input wired to a safe output, and encoders with their own diagnostics.
- A hazard and risk analysis for the actual application (ISO 12100), and a target SIL or PL derived from it.
- A verified worst-case execution time for the control cycle on the target CPU, not only measured jitter.
- A reviewed security policy for every system service. The secure image enforces a policy for all processes, but the base-system rules were learned, not reviewed.
- Systematic-capability evidence for the software process: requirements traceability, coding standard (for example MISRA C), reviews, and coverage.
