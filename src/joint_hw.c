/*
 * joint_hw — simulated servo drive + robotic joint (stands in for hardware).
 *
 * Runs the physics on its own 1 kHz clock so the world keeps moving whether
 * or not any software answers. Exposes "registers" in /pg_hw_regs (shared
 * only with the driver's group, like MMIO) and implements the two drive-side
 * protections a real servo drive has:
 *
 *   STO input     /pg_sto_line, written only by safety_ctrl. Bypasses the
 *                 driver, so a dead or hung driver cannot keep torque on.
 *   Dead-man WDT  if the controller heartbeat on the STO line stops for
 *                 PG_DRIVE_WDT_TICKS ms, the drive latches STO by itself.
 *                 Only a live controller can re-arm it (reset_token).
 */
#include "pg_common.h"
#include "pg_joint_model.h"

#include <sched.h>
#include <signal.h>
#include <sys/neutrino.h>
#include <sys/trace.h>

static volatile sig_atomic_t g_running = 1;
static void on_signal(int sig) { (void)sig; g_running = 0; }

int main(void) {
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    slog2_buffer_t slog = pg_slog_init("pg_joint_hw");

    struct sched_param sp = { .sched_priority = PG_PRIO_JOINT_HW };
    if (sched_setscheduler(0, SCHED_FIFO, &sp) == -1) perror("sched_setscheduler");

    /* Registers: rw for joint_hw and the driver group only */
    pg_hw_regs_t *regs = pg_shm_create(PG_SHM_HW_REGS, sizeof(*regs), 0660,
                                       PG_UID_JOINT_HW, PG_GID_HWBUS);
    if (!regs) { perror("shm hw regs"); return EXIT_FAILURE; }

    int chid = ChannelCreate(_NTO_CHF_FIXED_PRIORITY | _NTO_CHF_PRIVATE);
    int coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);
    struct sigevent ev;
    SIGEV_PULSE_INIT(&ev, coid, PG_PRIO_JOINT_HW, _PULSE_CODE_MINAVAIL, 0);
    timer_t tid;
    if (chid == -1 || coid == -1 || timer_create(CLOCK_MONOTONIC, &ev, &tid) == -1) {
        perror("timer setup");
        return EXIT_FAILURE;
    }
    struct itimerspec its = { .it_value = { 0, PG_PERIOD_NS }, .it_interval = { 0, PG_PERIOD_NS } };
    if (timer_settime(tid, TIMER_PRECISE, &its, NULL) == -1) timer_settime(tid, 0, &its, NULL);

    static const pg_keep_t keep[] = { { PROCMGR_AID_TRACE, 0, 0 } };
    int denied = pg_drop_privileges(PG_UID_JOINT_HW, PG_GID_HWBUS, keep, 1);
    slog2f(slog, 0, SLOG2_INFO, "joint_hw[%d] uid=%d prio=%d abilities denied+locked=%d",
           (int)getpid(), (int)getuid(), PG_PRIO_JOINT_HW, denied);
    printf("[joint_hw] PID %d uid %d prio %d: drive online, STO latched until a controller arms it\n",
           (int)getpid(), (int)getuid(), PG_PRIO_JOINT_HW);
    fflush(stdout);

    pg_joint_t joint;
    pg_joint_init(&joint, 0xC0B07ULL ^ (uint64_t)getpid());

    /* Resume from the previous registers if the "hardware" was restarted */
    if (regs->magic == PG_HW_MAGIC) {
        joint.angle = regs->true_angle_rad;
    }

    const pg_sto_line_t *sto = NULL;
    uint64_t tick = 0, last_hb = 0, last_hb_tick = 0, last_cmd_seq = 0, last_cmd_tick = 0;
    uint32_t last_reset_token = 0, last_inject_gen = regs->inject_gen;
    uint32_t wdt_latched = 1, wdt_trips = regs->magic == PG_HW_MAGIC ? regs->wdt_trips : 0;
    uint32_t wdt_rearms = regs->magic == PG_HW_MAGIC ? regs->wdt_rearms : 0;
    uint64_t trip_tick = 0;
    uint32_t prev_sto_engaged = 1;
    int have_token = 0;
    float last_reaction = 0.0f, last_outage = 0.0f;
    struct _pulse pulse;

    while (g_running) {
        if (MsgReceivePulse(chid, &pulse, sizeof(pulse), NULL) == -1) {
            if (errno == EINTR) continue;
            break;
        }
        tick++;

        if (!sto && (tick % 10U) == 1U) {
            sto = pg_shm_map(PG_SHM_STO_LINE, sizeof(pg_sto_line_t), 0);
            if (sto && sto->magic != PG_STO_MAGIC) { munmap((void *)sto, sizeof(*sto)); sto = NULL; }
        }

        /* --- STO input + dead-man watchdog --- */
        uint32_t sto_request = 1;
        if (sto) {
            uint64_t hb = sto->heartbeat;
            if (hb != last_hb) { last_hb = hb; last_hb_tick = tick; }
            sto_request = sto->sto_request;
            if (!have_token) { last_reset_token = sto->reset_token; have_token = 1; }
        }
        uint64_t hb_age = tick - last_hb_tick;
        if (!wdt_latched && hb_age > PG_DRIVE_WDT_TICKS) {
            wdt_latched = 1;
            wdt_trips++;
            trip_tick = tick;
            last_reaction = (float)hb_age;
            TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_DRIVE_WDT_STO,
                       (unsigned)(hb_age * 1000U), wdt_trips);
            slog2f(slog, 0, SLOG2_CRITICAL,
                   "joint_hw: controller heartbeat silent %llu ms -> drive STO latched (trip %u)",
                   (unsigned long long)hb_age, wdt_trips);
        }
        if (wdt_latched && sto && hb_age <= 1 && sto->reset_token != last_reset_token) {
            last_reset_token = sto->reset_token;
            wdt_latched = 0;
            wdt_rearms++;
            if (trip_tick) {
                last_outage = (float)(tick - trip_tick);
                TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_DRIVE_REARMED,
                           (unsigned)((tick - trip_tick) * 1000U), wdt_rearms);
                slog2f(slog, 0, SLOG2_INFO,
                       "joint_hw: re-armed by controller pid %d after %llu ms in STO",
                       sto->ctrl_pid, (unsigned long long)(tick - trip_tick));
            }
            trip_tick = 0;
        }
        uint32_t sto_engaged = (sto_request || wdt_latched) ? 1U : 0U;
        if (sto_engaged && !prev_sto_engaged) {
            TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_DRIVE_STO_ON,
                       (unsigned)tick, wdt_latched ? 2U : 1U);
        }
        prev_sto_engaged = sto_engaged;

        /* --- Fault injection register (written by the root test harness) --- */
        uint32_t gen = regs->inject_gen;
        if (gen != last_inject_gen) {
            last_inject_gen = gen;
            uint32_t mode = regs->inject_mode;
            if (mode != PG_FAULT_BEARING_WEAR && mode != PG_FAULT_ENCODER_DRIFT) mode = PG_FAULT_NONE;
            pg_joint_set_fault(&joint, mode, regs->inject_severity);
            slog2f(slog, 0, SLOG2_WARNING, "joint_hw: physical fault mode=%u severity=%.2f",
                   mode, regs->inject_severity);
        }

        /* --- Command register (written by the driver) --- */
        uint64_t cs = regs->cmd_seq;
        if (cs != last_cmd_seq) { last_cmd_seq = cs; last_cmd_tick = tick; }
        double cmd = (tick - last_cmd_tick <= PG_DRIVE_CMD_TIMEOUT) ? regs->cmd_torque_nm : 0.0;

        pg_joint_meas_t m;
        pg_joint_step(&joint, cmd, (int)sto_engaged, &m);

        uint32_t s = pg_seq_write_begin(&regs->seq);
        regs->magic = PG_HW_MAGIC;
        regs->hw_tick = tick;
        regs->angle_enc_rad = m.angle_enc;
        regs->angle_motor_rad = m.angle_motor;
        regs->vel_rad_s = m.vel_meas;
        regs->motor_torque_nm = m.motor_torque;
        regs->model_torque_nm = m.model_torque;
        regs->true_angle_rad = joint.angle;
        regs->sto_engaged = sto_engaged;
        regs->wdt_latched = wdt_latched;
        regs->wdt_trips = wdt_trips;
        regs->wdt_rearms = wdt_rearms;
        regs->last_wdt_reaction_ms = last_reaction;
        regs->last_ctrl_outage_ms = last_outage;
        regs->fault_mode = joint.fault_mode;
        regs->fault_severity = (float)joint.fault_severity;
        pg_seq_write_end(&regs->seq, s);
    }

    timer_delete(tid);
    return EXIT_SUCCESS;
}
