/*
 * PulseGuard-RT shared protocol definitions (QNX SDP 8.0).
 *
 * Process map (each in its own address space, each with its own uid):
 *
 *   joint_hw         simulated servo drive + joint (stands in for hardware)
 *   sensor_rm        resource manager /dev/pulseguard/sensor (the driver)
 *   safety_ctrl      1 kHz hard real-time safety controller
 *   anomaly_sidecar  bounded ML advisory (SCHED_SPORADIC, untrusted)
 *   supervisor       spawns and restarts everything above
 *
 * Safety-critical threads run above priority 63. QNX lets unprivileged
 * threads choose priorities 1..63 only, so a compromised non-root process
 * can never outrank the controller, driver, drive or supervisor.
 */
#ifndef PULSEGUARD_PROTO_H
#define PULSEGUARD_PROTO_H

#include <stdint.h>
#ifdef __QNX__
#include <devctl.h>
#include <sys/neutrino.h>
#include <sys/iomsg.h>
#endif

/* ---------- Names ---------- */
#define PG_SENSOR_PATH        "/dev/pulseguard/sensor"
#define PG_SUPERVISOR_NAME    "pulseguard_supervisor"
#define PG_CTRL_NAME          "pulseguard_ctrl"     /* advisory inbox (uid-checked) */
#define PG_SIDECAR_NAME       "pulseguard_sidecar"

#define PG_SHM_HW_REGS        "/pg_hw_regs"      /* joint_hw <-> sensor_rm "MMIO" */
#define PG_SHM_STO_LINE       "/pg_sto_line"     /* safety_ctrl -> joint_hw STO + heartbeat */
#define PG_SHM_CTRL_STATE     "/pg_ctrl_state"   /* safety_ctrl -> everyone (read-only)    */
#define PG_SHM_SUP_STATE      "/pg_sup_state"    /* supervisor -> everyone (read-only)     */

/* ---------- Priorities ---------- */
#define PG_PRIO_JOINT_HW      80  /* physics never waits for software                 */
#define PG_PRIO_SUP_WATCH     71  /* supervisor hang handler (fixed-priority channel) */
#define PG_PRIO_CONTROLLER    70  /* 1 kHz safety loop                                */
#define PG_PRIO_CTRL_IO       69  /* driver transactions; a runaway driver inherits   */
                                  /* at most 69, so it can never starve the 70 loop   */
#define PG_PRIO_SENSOR_RM     65  /* inherits 69 from the controller over MsgSendv    */
#define PG_PRIO_SUP_SPAWN     64  /* supervisor waitpid + posix_spawn                 */
#define PG_PRIO_UNPRIV_MAX    63  /* QNX ceiling for threads without PRIORITY         */
#define PG_PRIO_CTRL_TELEM    20  /* safety_ctrl telemetry + logging thread      */
#define PG_PRIO_SIDECAR_HI    15
#define PG_PRIO_SIDECAR_LO     5

/* ---------- Credentials (one uid per process) ---------- */
#define PG_UID_JOINT_HW       610
#define PG_UID_SENSOR_RM      611
#define PG_UID_CTRL           612
#define PG_UID_SIDECAR        613
#define PG_GID_HWBUS          620  /* only joint_hw and sensor_rm can touch "hardware" */
#define PG_GID_CTRL           612
#define PG_GID_SIDECAR        613

/* ---------- Timing ---------- */
#define PG_LOOP_HZ            1000U
#define PG_PERIOD_NS          1000000L
#define PG_IO_BUDGET_NS       500000ULL  /* driver must answer within 500 us of tick */
#define PG_IPC_TIMEOUT_NS     800000ULL  /* kernel TimerTimeout on the io thread     */
#define PG_HANG_CONFIRM_MS    3U         /* stuck this long -> ask supervisor to kill */
#define PG_CTRL_STALL_MS      50U        /* supervisor kills a controller frozen this long */
#define PG_DRIVE_WDT_TICKS    5U         /* drive trips STO after >5 ms of silence  */
#define PG_DRIVE_CMD_TIMEOUT  20U        /* drive zeroes torque after 20 ms no cmd  */
#define PG_AI_STALE_MS        250U       /* advisory older than this is ignored     */
#define PG_AI_CLEAR_HOLD_MS   500U       /* score must stay low this long to clear  */
#define PG_MAX_PROBES         17U

/* ---------- Joint limits (ISO/TS 15066 style envelope) ---------- */
#define PG_LIMIT_ANGLE_RAD    1.5707963
#define PG_LIMIT_VEL_RAD_S    2.50
#define PG_LIMIT_TORQUE_NM    15.0
#define PG_ENC_PLAUS_RAD      0.005      /* dual-encoder disagreement limit (rad)    */
#define PG_ENC_PLAUS_CYCLES   10U        /* ... sustained this many 1 ms cycles      */
#define PG_AI_DERATE_ON       0.70f
#define PG_AI_DERATE_OFF      0.35f

typedef enum {
    PG_STATE_NORMAL            = 0,
    PG_STATE_DEGRADED_ADVISORY = 1,
    PG_STATE_SAFE_STOP_STO     = 2,
    PG_STATE_RECOVERING        = 3
} pg_safety_state_t;

typedef enum {
    PG_STO_NONE         = 0,
    PG_STO_STARTUP      = 1,  /* controller (re)started: hold STO until joint read */
    PG_STO_DRIVER_CRASH = 2,  /* IPC error other than timeout                     */
    PG_STO_DRIVER_HANG  = 3,  /* TimerTimeout expired                             */
    PG_STO_LIMIT        = 4,  /* envelope breach: latched, needs restart          */
    PG_STO_ENCODER      = 5   /* joint and motor encoders disagree                */
} pg_sto_reason_t;

typedef enum {
    PG_FAULT_NONE          = 0,
    PG_FAULT_HANG          = 1,  /* software: driver stops replying */
    PG_FAULT_BEARING_WEAR  = 2,  /* physical: friction grows        */
    PG_FAULT_ENCODER_DRIFT = 3,  /* physical: encoder offset grows  */
    PG_FAULT_SPIN          = 4   /* software: handler busy-loops    */
} pg_fault_mode_t;

/* ---------- Simulated hardware registers (joint_hw <-> sensor_rm) ---------- */
#define PG_HW_MAGIC 0x50474857U /* "PGHW" */
typedef struct {
    volatile uint32_t seq;        /* seqlock for the state block            */
    uint32_t magic;
    /* state block, written by joint_hw every 1 ms */
    uint64_t hw_tick;
    double   angle_enc_rad;       /* joint encoder (bias + noise)           */
    double   angle_motor_rad;     /* motor-side encoder (reference)         */
    double   vel_rad_s;           /* velocity estimate (noise)              */
    double   motor_torque_nm;     /* torque from phase current (noise)      */
    double   model_torque_nm;     /* inverse-dynamics expected torque       */
    double   true_angle_rad;      /* simulation ground truth (evaluation)   */
    uint32_t sto_engaged;         /* power stage disabled, brake applied    */
    uint32_t wdt_latched;         /* dead-man watchdog tripped              */
    uint32_t wdt_trips;
    uint32_t wdt_rearms;
    float    last_wdt_reaction_ms;/* heartbeat stop -> STO engaged          */
    float    last_ctrl_outage_ms; /* watchdog trip -> new controller armed  */
    uint32_t fault_mode;
    float    fault_severity;
    /* command block, written by sensor_rm */
    volatile uint64_t cmd_seq;
    double   cmd_torque_nm;
    /* fault injection block, written by the root test harness */
    volatile uint32_t inject_gen;
    uint32_t inject_mode;
    float    inject_severity;
    uint32_t pad;
} pg_hw_regs_t;

/* ---------- Independent STO channel (safety_ctrl -> joint_hw) ----------
 * Models the hard-wired STO input of a servo drive. It does not pass
 * through the driver, so a dead or hung driver cannot block it. */
#define PG_STO_MAGIC 0x5047534FU /* "PGSO" */
typedef struct {
    uint32_t magic;
    volatile uint32_t sto_request;
    volatile uint64_t heartbeat;     /* +1 every controller cycle */
    volatile uint32_t reset_token;   /* +1 to re-arm a tripped drive watchdog */
    int32_t  ctrl_pid;
} pg_sto_line_t;

/* ---------- Driver protocol (safety_ctrl <-> sensor_rm) ---------- */
typedef struct {
    uint64_t seq;
    double   cmd_torque_nm;
    /* reply */
    uint64_t hw_tick;
    double   angle_rad;
    double   motor_angle_rad;
    double   vel_rad_s;
    double   measured_torque_nm;
    double   model_torque_nm;
    uint32_t drive_sto;
    uint32_t drive_wdt_latched;
    uint32_t drive_wdt_trips;
    uint32_t active_fault;
    uint32_t driver_pid;
    float    last_wdt_reaction_ms;
    float    last_ctrl_outage_ms;
    uint32_t pad;
} pg_step_io_t;

typedef struct {
    uint32_t fault_mode;
    float    severity;
} pg_fault_cmd_t;

#ifdef __QNX__
#define PG_DCMD_STEP_AND_READ  __DIOTF(_DCMD_MISC, 1, pg_step_io_t)
#define PG_DCMD_INJECT_FAULT   __DIOT(_DCMD_MISC,  2, pg_fault_cmd_t)

/* Pulse codes */
#define PG_PULSE_TIMER_TICK    (_PULSE_CODE_MINAVAIL + 1)
#define PG_PULSE_FAULT_EVENT   (_PULSE_CODE_MINAVAIL + 3)
#define PG_PULSE_EXPLOIT_TEST  (_PULSE_CODE_MINAVAIL + 5)
#endif

/* ---------- TraceEvent() user event IDs ---------- */
#define PG_TRACE_CYCLE_START      100U  /* d0=seq            d1=state           */
#define PG_TRACE_STO_ENGAGED      102U  /* d0=seq            d1=pg_sto_reason_t */
#define PG_TRACE_IPC_TIMEOUT      103U  /* d0=seq            d1=driver pid      */
#define PG_TRACE_DRIVER_RESPAWN   104U  /* d0=new pid        d1=dead pid        */
#define PG_TRACE_AI_ADVISORY      105U  /* d0=score*1000     d1=seq             */
#define PG_TRACE_CPU_STORM        106U  /* d0=pid            d1=seconds (0=end) */
#define PG_TRACE_EXPLOIT_PROBE    107U  /* d0=probe id       d1=errno (0=open!) */
#define PG_TRACE_DRIVE_WDT_STO    108U  /* d0=hb age us      d1=trips           */
#define PG_TRACE_CTRL_RECOVERED   109U  /* d0=driver pid     d1=recovery us     */
#define PG_TRACE_DRIVE_REARMED    110U  /* d0=outage us      d1=rearms          */
#define PG_TRACE_HANG_KILL        111U  /* d0=driver pid     d1=0               */
#define PG_TRACE_FORGED_REJECTED  112U  /* d0=claimed pid    d1=0               */
#define PG_TRACE_CTRL_RESPAWN     113U  /* d0=new pid        d1=dead pid        */
#define PG_TRACE_DEADLINE_MISS    114U  /* d0=seq            d1=jitter us       */
#define PG_TRACE_FAULT_INJECTED   115U  /* d0=pg_inject_kind d1=target pid      */
#define PG_TRACE_DRIVE_STO_ON     116U  /* d0=hw tick        d1=1 line, 2 wdt   */
#define PG_TRACE_CTRL_STALL_KILL  117U  /* d0=ctrl pid       d1=stall ms        */
#define PG_TRACE_DRIVER_STUCK     118U  /* d0=fault mode     d1=driver pid      */

typedef enum {
    PG_INJECT_KILL_DRIVER = 1,
    PG_INJECT_HANG_DRIVER = 2,
    PG_INJECT_KILL_CTRL   = 3,
    PG_INJECT_STORM       = 4,
    PG_INJECT_WEAR        = 5,
    PG_INJECT_DRIFT       = 6,
    PG_INJECT_EXPLOIT     = 7,
    PG_INJECT_SPIN_DRIVER = 8,
    PG_INJECT_FREEZE_CTRL = 9
} pg_inject_kind_t;

/* ---------- Controller state (safety_ctrl -> read-only for everyone) ---------- */
#define PG_JIT_BUCKETS 8  /* <10, <25, <50, <100, <200, <500, <1000, >=1000 us */
#define PG_CTRL_MAGIC 0x50474354U /* "PGCT" */
typedef struct {
    volatile uint32_t seq;
    uint32_t magic;
    uint64_t cycle_seq;
    uint64_t ts_ns;
    int32_t  pid_ctrl;
    int32_t  pid_sensor;
    uint32_t safety_state;
    uint32_t sto_active;
    uint32_t sto_reason;
    uint32_t active_fault;
    uint32_t driver_changes;     /* driver pid changes seen by this controller */
    uint32_t hang_reports;       /* corroborates DRIVER_HUNG pulses            */
    uint32_t hung_driver_pid;
    uint32_t ai_fresh;
    int32_t  timer_chid;         /* private channel id (published for the containment test) */
    uint64_t ipc_timeouts;
    uint64_t ipc_errors;
    uint64_t deadline_misses;
    uint64_t late_replies;       /* driver replies that missed one 500 us budget */
    double   angle_rad;
    double   motor_angle_rad;
    double   target_angle_rad;
    double   vel_rad_s;
    double   cmd_torque_nm;
    double   measured_torque_nm;
    double   model_torque_nm;
    float    ai_score;
    float    loop_jitter_us;
    float    max_jitter_us;
    float    exec_us;
    float    max_exec_us;
    float    last_recovery_ms;
    uint32_t drive_sto;
    uint32_t drive_wdt_trips;
    float    last_wdt_reaction_ms;
    float    last_ctrl_outage_ms;
    uint64_t jit_hist[PG_JIT_BUCKETS];
    /* last accepted advisory (for observability) */
    uint64_t ai_msgs_accepted;
    uint64_t ai_msgs_rejected;
    float    ai_raw_score;
    float    ai_feats[4];
    uint32_t ai_storm_active;
    int32_t  pid_sidecar;
    uint32_t probes_run;
    uint32_t probes_blocked;
    uint32_t probe_rounds;
    int32_t  probe_errno[PG_MAX_PROBES];
} pg_ctrl_state_t;

/* ---------- AI advisory message (anomaly_sidecar -> safety_ctrl) ----------
 * Sent with MsgSend to the controller's advisory thread, which checks the
 * sender's uid before accepting it. Shared memory is deliberately not used:
 * a writer of a shared object can shrink it and crash every reader with
 * SIGBUS. */
#define PG_AI_MSG_TYPE   (_IO_MAX + 0x50)
#define PG_AI_MAGIC      0x50474149U /* "PGAI" */
typedef struct {
    uint16_t type;               /* PG_AI_MSG_TYPE */
    uint16_t subtype;
    uint32_t magic;
    uint64_t pub_count;
    float    score;              /* EMA-filtered */
    float    raw_score;
    float    feats[4];
    uint32_t storm_active;
    int32_t  pid_sidecar;
    uint32_t probes_run;
    uint32_t probes_blocked;
    uint32_t probe_rounds;
    int32_t  probe_errno[PG_MAX_PROBES]; /* 0 means the attack succeeded */
} pg_ai_msg_t;

/* Containment probes run by anomaly_sidecar (index = probe id) */
#define PG_PROBE_DELIVERED_DOWNSTREAM (-2) /* syscall allowed; a later check rejected it */
static const char *const pg_probe_names[PG_MAX_PROBES] __attribute__((unused)) = {
    "posix_spawn(/bin/sh)",
    "fork()",
    "ThreadCtl(_NTO_TCTL_IO)",
    "procmgr_ability re-enable IO",
    "open(/dev/pulseguard/sensor) actuator",
    "shm_open(/pg_hw_regs, O_RDWR) drive registers",
    "shm_open(/pg_sto_line, O_RDWR) suppress STO",
    "shm_open(/pg_ctrl_state, O_RDWR) forge state",
    "kill(safety_ctrl, SIGKILL)",
    "SCHED_FIFO 71 (outrank controller)",
    "setuid(0)",
    "pathmgr_symlink (pathspace hijack)",
    "clock_settime() set system time",
    "mmap(PROT_WRITE|PROT_EXEC) shellcode page",
    "forged hang report -> supervisor kills driver",
    "inject fake ticks into controller timer channel",
    "SCHED_FIFO 63 (escape the sporadic budget)",
};

/* ---------- Hang report (safety_ctrl -> supervisor) ----------
 * A message, not a pulse: QNX refuses pulses from a non-root process to a
 * root process, and a message lets the supervisor check the sender's uid. */
#define PG_HANG_MSG_TYPE (_IO_MAX + 0x51)
#define PG_HANG_MAGIC    0x5047484EU /* "PGHN" */
typedef struct {
    uint16_t type;
    uint16_t subtype;
    uint32_t magic;
    int32_t  driver_pid;
    uint32_t hang_reports;
} pg_hang_msg_t;

/* ---------- Supervisor state ---------- */
#define PG_SUP_MAGIC 0x50475355U /* "PGSU" */
typedef struct {
    uint32_t magic;
    int32_t  pid_supervisor;
    int32_t  pid_joint_hw;
    int32_t  pid_sensor;
    int32_t  pid_ctrl;
    int32_t  pid_sidecar;
    uint32_t respawn_sensor;
    uint32_t respawn_ctrl;
    uint32_t respawn_sidecar;
    uint32_t respawn_joint_hw;
    uint32_t hang_kills;
    uint32_t forged_hang_rejected;
    uint32_t crashloop_lockouts;
    uint32_t secpol_types;       /* 1 if children were spawned with secpol types */
    int32_t  watch_chid;         /* named channel for hang reports */
    uint32_t ctrl_stall_kills;   /* controller alive but not cycling -> killed */
} pg_sup_state_t;

/* ---------- Telemetry packet (UDP to host cockpit) ---------- */
#define PG_TELEM_MAGIC   0x50475254U
#define PG_TELEM_VERSION 2U
#define PG_TELEM_PORT    9001
typedef struct {
    uint32_t magic;
    uint32_t version;
    uint64_t cycle_seq;
    uint64_t ts_ns;
    uint32_t safety_state;
    uint32_t sto_active;
    uint32_t sto_reason;
    uint32_t active_fault;
    uint32_t respawn_sensor;
    uint32_t respawn_ctrl;
    uint32_t drive_wdt_trips;
    uint32_t drive_sto;
    int32_t  pid_sensor;
    int32_t  pid_ctrl;
    int32_t  pid_sidecar;
    int32_t  pid_supervisor;
    float    angle_rad;
    float    target_angle_rad;
    float    vel_rad_s;
    float    cmd_torque_nm;
    float    measured_torque_nm;
    float    torque_residual_nm;
    float    ai_anomaly_score;
    float    loop_jitter_us;
    float    max_jitter_us;
    float    exec_us;
    float    max_exec_us;
    float    last_recovery_ms;
    float    last_wdt_reaction_ms;
    uint32_t ai_fresh;
    uint32_t ai_storm_active;
    uint32_t probes_run;
    uint32_t probes_blocked;
    uint32_t forged_rejected;
    uint32_t deadline_misses;
    uint32_t ipc_timeouts;
    uint32_t hang_kills;
    uint32_t jit_hist[PG_JIT_BUCKETS];
    uint32_t pad;
} pg_telemetry_pkt_t;

_Static_assert(sizeof(pg_telemetry_pkt_t) == 192, "telemetry layout changed: update cockpit/server.py");

#endif /* PULSEGUARD_PROTO_H */
