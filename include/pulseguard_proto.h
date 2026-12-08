#ifndef PULSEGUARD_PROTO_H
#define PULSEGUARD_PROTO_H

#include <stdint.h>
#include <devctl.h>
#include <sys/neutrino.h>

/* QNX namespace & shared-memory attach points */
#define PG_SENSOR_PATH       "/dev/pulseguard/sensor"
#define PG_CTRL_NAME         "pulseguard_ctrl"
#define PG_SUPERVISOR_NAME   "pulseguard_supervisor"
#define PG_SIDECAR_NAME      "pulseguard_sidecar"
#define PG_SHM_NAME          "/pulseguard_state"

/* Real-time scheduling priorities (QNX 8.0) */
#define PG_PRIO_CONTROLLER   60   /* Hard RT 1 kHz safety loop (highest) */
#define PG_PRIO_SENSOR_RM    50   /* Priority-inherited to 60 during IPC */
#define PG_PRIO_SUPERVISOR   40   /* Event-driven watchdog & respawner   */
#define PG_PRIO_SIDECAR_HI   15   /* Bounded ML sidecar normal priority  */
#define PG_PRIO_SIDECAR_LO    5   /* SCHED_SPORADIC low fallback prio    */

/* Force-Limited Surgical / Cobotic Robotic Joint (ISO/TS 15066) */
#define PG_LOOP_HZ           1000U
#define PG_DT_SEC            0.001
#define PG_JOINT_INERTIA     0.18
#define PG_JOINT_DAMPING     0.45
#define PG_JOINT_GRAV_NM     2.20
#define PG_LIMIT_ANGLE_RAD   1.5707963 /* +-90 deg hard safety wall      */
#define PG_LIMIT_VEL_RAD_S   2.50      /* rad/s velocity ceiling         */
#define PG_LIMIT_TORQUE_NM   15.0      /* ISO/TS 15066 contact torque    */
#define PG_BRAKE_TORQUE_NM   25.0      /* Fail-safe spring brake clamp   */

typedef enum {
    PG_STATE_NORMAL            = 0,
    PG_STATE_DEGRADED_ADVISORY = 1,
    PG_STATE_SAFE_STOP_STO     = 2,
    PG_STATE_RECOVERING        = 3
} pg_safety_state_t;

typedef enum {
    PG_FAULT_NONE          = 0,
    PG_FAULT_HANG          = 1,
    PG_FAULT_BEARING_WEAR  = 2,
    PG_FAULT_ENCODER_DRIFT = 3,
    PG_FAULT_CPU_STORM     = 4
} pg_fault_mode_t;

typedef struct {
    uint64_t seq;
    uint64_t timestamp_ns;
    double   cmd_torque_nm;
    uint32_t sto_active;
    uint32_t reserved;
    double   angle_rad;
    double   vel_rad_s;
    double   measured_torque_nm;
    double   model_torque_nm;
    uint32_t active_fault;
    uint32_t driver_pid;
} pg_step_io_t;

typedef struct {
    uint32_t fault_mode;
    float    severity;
} pg_fault_cmd_t;

#define PG_DCMD_STEP_AND_READ  __DIOTF(_DCMD_MISC, 1, pg_step_io_t)
#define PG_DCMD_INJECT_FAULT   __DIOT(_DCMD_MISC,  2, pg_fault_cmd_t)

/* Non-blocking QNX Pulse codes */
#define PG_PULSE_TIMER_TICK    (_PULSE_CODE_MINAVAIL + 1)
#define PG_PULSE_AI_ADVISORY   (_PULSE_CODE_MINAVAIL + 2)
#define PG_PULSE_FAULT_EVENT   (_PULSE_CODE_MINAVAIL + 3)
#define PG_PULSE_DRIVER_HUNG   (_PULSE_CODE_MINAVAIL + 4)
#define PG_PULSE_EXPLOIT_TEST  (_PULSE_CODE_MINAVAIL + 5)

/* Custom kernel TraceEvent() user event IDs */
#define PG_TRACE_CYCLE_START    100U
#define PG_TRACE_IPC_COMPLETE   101U
#define PG_TRACE_STO_ENGAGED    102U
#define PG_TRACE_IPC_TIMEOUT    103U
#define PG_TRACE_DRIVER_RESPAWN 104U
#define PG_TRACE_AI_ADVISORY    105U
#define PG_TRACE_CPU_STORM      106U
#define PG_TRACE_EXPLOIT_BLOCKED 107U

/* Lock-free shared-memory snapshot published at 1 kHz by safety_ctrl */
typedef struct {
    volatile uint64_t seq_lock; /* even = stable, odd = writer active */
    uint64_t cycle_seq;
    uint64_t ts_ns;
    int32_t  pid_sensor;
    int32_t  pid_ctrl;
    int32_t  pid_sidecar;
    int32_t  pid_supervisor;
    uint32_t safety_state;
    uint32_t sto_active;
    uint32_t active_fault;
    uint32_t respawn_count;
    uint32_t ai_storm_active;
    uint32_t exploit_blocked;
    uint64_t ipc_timeouts;
    uint64_t ipc_errors;
    double   angle_rad;
    double   target_angle_rad;
    double   vel_rad_s;
    double   cmd_torque_nm;
    double   measured_torque_nm;
    double   model_torque_nm;
    float    ai_anomaly_score;
    float    loop_jitter_us;
    float    max_jitter_us;
    float    last_recovery_ms;
} pg_shared_state_t;

/* Telemetry packet streamed over io-sock UDP (port 9000) to Host Cockpit */
typedef struct {
    uint32_t magic;
    uint32_t version;
    uint64_t cycle_seq;
    uint64_t ts_ns;
    uint32_t safety_state;
    uint32_t sto_active;
    uint32_t active_fault;
    uint32_t respawn_count;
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
    float    last_recovery_ms;
    uint32_t exploit_blocked;
    uint32_t ai_storm_active;
} pg_telemetry_pkt_t;

#define PG_TELEM_MAGIC         0x50475254U
#define PG_TELEM_PORT          9001

#endif /* PULSEGUARD_PROTO_H */
