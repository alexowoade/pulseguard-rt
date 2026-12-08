/*
 * fault_inject — root test harness for PulseGuard-RT.
 *
 *   kill        SIGKILL the driver (sensor_rm)
 *   kill-ctrl   SIGKILL the safety controller (supervisor restarts it)
 *   freeze-ctrl SIGSTOP the safety controller (alive, not running: only the
 *               drive's watchdog and the supervisor's stall check can tell)
 *   hang        driver handler deadlocks (no reply, no unblock handling)
 *   spin        driver handler busy-loops (runaway driver)
 *   storm [s]   AI sidecar burns 100% CPU for s seconds
 *   wear [sev]  physical bearing wear in the drive
 *   drift [sev] physical encoder drift in the drive
 *   exploit     AI sidecar runs the 17 containment probes
 *   clear       remove all injected faults
 *   status      one-line system status (key=value)
 *   probes      table of the last containment probe results
 *   json        full status as JSON
 *
 * Every injection is stamped with a TraceEvent so the kernel trace shows the
 * exact moment a fault began.
 */
#include "pg_common.h"

#include <signal.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <sys/neutrino.h>
#include <sys/trace.h>

static int read_ctrl(pg_ctrl_state_t *st) {
    const pg_ctrl_state_t *p = pg_shm_map(PG_SHM_CTRL_STATE, sizeof(*p), 0);
    if (!p) return -1;
    int rc = pg_seq_read(&p->seq, st, p, sizeof(*st));
    munmap((void *)p, sizeof(*p));
    return rc;
}

static int read_sup(pg_sup_state_t *s) {
    const pg_sup_state_t *p = pg_shm_map(PG_SHM_SUP_STATE, sizeof(*p), 0);
    if (!p) { memset(s, 0, sizeof(*s)); return -1; }
    *s = *p;
    munmap((void *)p, sizeof(*p));
    return 0;
}

static int read_hw(pg_hw_regs_t *h) {
    const pg_hw_regs_t *p = pg_shm_map(PG_SHM_HW_REGS, sizeof(*p), 0);
    if (!p) { memset(h, 0, sizeof(*h)); return -1; }
    int rc = pg_seq_read(&p->seq, h, p, sizeof(*h));
    munmap((void *)p, sizeof(*p));
    return rc;
}

static void mark(pg_inject_kind_t k, int pid) {
    TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_FAULT_INJECTED, (unsigned)k, (unsigned)pid);
}

static int driver_fault(uint32_t mode) {
    int fd = open(PG_SENSOR_PATH, O_RDWR);
    if (fd == -1) { perror("open(" PG_SENSOR_PATH ")"); return EXIT_FAILURE; }
    pg_fault_cmd_t cmd = { mode, 1.0f };
    pg_sup_state_t sup;
    read_sup(&sup);
    if (mode == PG_FAULT_HANG) mark(PG_INJECT_HANG_DRIVER, sup.pid_sensor);
    if (mode == PG_FAULT_SPIN) mark(PG_INJECT_SPIN_DRIVER, sup.pid_sensor);
    int rc = devctl(fd, PG_DCMD_INJECT_FAULT, &cmd, sizeof(cmd), NULL);
    close(fd);
    if (rc != EOK) { fprintf(stderr, "devctl(INJECT_FAULT): %s\n", strerror(rc)); return EXIT_FAILURE; }
    printf("[fault_inject] driver software fault mode=%u armed\n", mode);
    return EXIT_SUCCESS;
}

static int physical_fault(uint32_t mode, float sev) {
    pg_hw_regs_t *r = pg_shm_map(PG_SHM_HW_REGS, sizeof(*r), 1);
    if (!r) { perror("shm " PG_SHM_HW_REGS); return EXIT_FAILURE; }
    r->inject_mode = mode;
    r->inject_severity = sev;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    r->inject_gen = r->inject_gen + 1U;
    munmap(r, sizeof(*r));
    if (mode == PG_FAULT_BEARING_WEAR) mark(PG_INJECT_WEAR, 0);
    if (mode == PG_FAULT_ENCODER_DRIFT) mark(PG_INJECT_DRIFT, 0);
    printf("[fault_inject] physical fault mode=%u severity=%.2f injected into drive\n", mode, sev);
    return EXIT_SUCCESS;
}

static int sidecar_pulse(int code, int value) {
    int coid = name_open(PG_SIDECAR_NAME, 0);
    if (coid == -1) { perror("name_open(" PG_SIDECAR_NAME ")"); return EXIT_FAILURE; }
    int rc = MsgSendPulse(coid, PG_PRIO_SIDECAR_HI, code, value);
    name_close(coid);
    return rc == -1 ? EXIT_FAILURE : EXIT_SUCCESS;
}

static void print_status(void) {
    pg_ctrl_state_t st; pg_sup_state_t sup; pg_hw_regs_t hw;
    memset(&st, 0, sizeof(st));
    read_ctrl(&st); read_sup(&sup); read_hw(&hw);
    printf("seq=%llu state=%u sto=%u reason=%u fault=%u drv_respawns=%u ctrl_respawns=%u hang_kills=%u "
           "forged_rejected=%u to=%llu late=%llu err=%llu miss=%llu pids(sup=%d,hw=%d,drv=%d,ctrl=%d,ai=%d) "
           "ang=%.3f tau=%.2fNm ai=%.3f ai_fresh=%u jit=%.1fus maxjit=%.1fus exec=%.1fus maxexec=%.1fus "
           "recov=%.2fms drive_sto=%u wdt_trips=%u wdt_react=%.1fms ctrl_outage=%.1fms storm=%u "
           "probes=%u/%u ai_rejected=%llu secpol=%u\n",
           (unsigned long long)st.cycle_seq, st.safety_state, st.sto_active, st.sto_reason, st.active_fault,
           sup.respawn_sensor, sup.respawn_ctrl, sup.hang_kills, sup.forged_hang_rejected,
           (unsigned long long)st.ipc_timeouts, (unsigned long long)st.late_replies,
           (unsigned long long)st.ipc_errors, (unsigned long long)st.deadline_misses, sup.pid_supervisor, sup.pid_joint_hw, sup.pid_sensor,
           sup.pid_ctrl, sup.pid_sidecar, st.angle_rad, st.measured_torque_nm, st.ai_score, st.ai_fresh,
           st.loop_jitter_us, st.max_jitter_us, st.exec_us, st.max_exec_us, st.last_recovery_ms,
           hw.sto_engaged, hw.wdt_trips, hw.last_wdt_reaction_ms, hw.last_ctrl_outage_ms,
           st.ai_storm_active, st.probes_blocked, st.probes_run,
           (unsigned long long)st.ai_msgs_rejected, sup.secpol_types);
}

static void print_json(void) {
    pg_ctrl_state_t st; pg_sup_state_t sup; pg_hw_regs_t hw;
    memset(&st, 0, sizeof(st));
    read_ctrl(&st); read_sup(&sup); read_hw(&hw);
    printf("{\"seq\":%llu,\"state\":%u,\"sto\":%u,\"sto_reason\":%u,\"fault\":%u,"
           "\"drv_respawns\":%u,\"ctrl_respawns\":%u,\"hang_kills\":%u,\"forged_rejected\":%u,"
           "\"crashloop_lockouts\":%u,\"ctrl_stall_kills\":%u,\"ipc_timeouts\":%llu,\"ipc_errors\":%llu,\"deadline_misses\":%llu,\"late_replies\":%llu,"
           "\"max_jitter_us\":%.1f,\"max_exec_us\":%.1f,\"last_recovery_ms\":%.2f,"
           "\"drive_sto\":%u,\"wdt_trips\":%u,\"wdt_reaction_ms\":%.1f,\"ctrl_outage_ms\":%.1f,"
           "\"ai_score\":%.3f,\"ai_fresh\":%u,\"ai_accepted\":%llu,\"ai_rejected\":%llu,"
           "\"secpol_types\":%u,\"pids\":{\"supervisor\":%d,\"joint_hw\":%d,\"sensor_rm\":%d,\"safety_ctrl\":%d,\"anomaly_sidecar\":%d},\"jit_hist\":[",
           (unsigned long long)st.cycle_seq, st.safety_state, st.sto_active, st.sto_reason, st.active_fault,
           sup.respawn_sensor, sup.respawn_ctrl, sup.hang_kills, sup.forged_hang_rejected,
           sup.crashloop_lockouts, sup.ctrl_stall_kills, (unsigned long long)st.ipc_timeouts, (unsigned long long)st.ipc_errors,
           (unsigned long long)st.deadline_misses, (unsigned long long)st.late_replies, st.max_jitter_us, st.max_exec_us, st.last_recovery_ms,
           hw.sto_engaged, hw.wdt_trips, hw.last_wdt_reaction_ms, hw.last_ctrl_outage_ms,
           st.ai_score, st.ai_fresh, (unsigned long long)st.ai_msgs_accepted,
           (unsigned long long)st.ai_msgs_rejected, sup.secpol_types,
           sup.pid_supervisor, sup.pid_joint_hw, sup.pid_sensor, sup.pid_ctrl, sup.pid_sidecar);
    for (int i = 0; i < PG_JIT_BUCKETS; i++) printf("%s%llu", i ? "," : "", (unsigned long long)st.jit_hist[i]);
    printf("],\"probes\":[");
    for (unsigned i = 0; i < PG_MAX_PROBES; i++)
        printf("%s{\"id\":%u,\"name\":\"%s\",\"errno\":%d,\"result\":\"%s\"}", i ? "," : "", i, pg_probe_names[i],
               st.probe_errno[i],
               st.probe_rounds == 0 ? "not run"
               : st.probe_errno[i] == PG_PROBE_DELIVERED_DOWNSTREAM ? "rejected by supervisor"
               : st.probe_errno[i] ? strerror(st.probe_errno[i]) : "SUCCEEDED");
    printf("]}\n");
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s kill|kill-ctrl|freeze-ctrl|hang|spin|storm [s]|wear [sev]|drift [sev]|exploit|clear|status|probes|json\n", argv[0]);
        return EXIT_FAILURE;
    }
    const char *c = argv[1];
    pg_sup_state_t sup;
    read_sup(&sup);

    if (!strcmp(c, "kill") || !strcmp(c, "kill-ctrl")) {
        int is_ctrl = !strcmp(c, "kill-ctrl");
        pid_t pid = is_ctrl ? sup.pid_ctrl : sup.pid_sensor;
        if (pid <= 0) { fprintf(stderr, "target pid unknown\n"); return EXIT_FAILURE; }
        mark(is_ctrl ? PG_INJECT_KILL_CTRL : PG_INJECT_KILL_DRIVER, pid);
        if (kill(pid, SIGKILL) == -1) { perror("kill"); return EXIT_FAILURE; }
        printf("[fault_inject] SIGKILL -> %s PID %d\n", is_ctrl ? "safety_ctrl" : "sensor_rm", (int)pid);
        return EXIT_SUCCESS;
    }
    if (!strcmp(c, "freeze-ctrl")) {
        pid_t pid = sup.pid_ctrl;
        if (pid <= 0) { fprintf(stderr, "target pid unknown\n"); return EXIT_FAILURE; }
        mark(PG_INJECT_FREEZE_CTRL, pid);
        if (kill(pid, SIGSTOP) == -1) { perror("kill"); return EXIT_FAILURE; }
        printf("[fault_inject] SIGSTOP -> safety_ctrl PID %d\n", (int)pid);
        return EXIT_SUCCESS;
    }
    if (!strcmp(c, "hang")) return driver_fault(PG_FAULT_HANG);
    if (!strcmp(c, "spin")) return driver_fault(PG_FAULT_SPIN);
    if (!strcmp(c, "wear")) return physical_fault(PG_FAULT_BEARING_WEAR, argc > 2 ? (float)atof(argv[2]) : 0.9f);
    if (!strcmp(c, "drift")) return physical_fault(PG_FAULT_ENCODER_DRIFT, argc > 2 ? (float)atof(argv[2]) : 0.95f);
    if (!strcmp(c, "storm")) {
        int s = argc > 2 ? atoi(argv[2]) : 4;
        mark(PG_INJECT_STORM, sup.pid_sidecar);
        int rc = sidecar_pulse(PG_PULSE_FAULT_EVENT, s);
        if (rc == EXIT_SUCCESS) printf("[fault_inject] AI CPU storm %d s triggered\n", s);
        return rc;
    }
    if (!strcmp(c, "exploit")) {
        mark(PG_INJECT_EXPLOIT, sup.pid_sidecar);
        int rc = sidecar_pulse(PG_PULSE_EXPLOIT_TEST, 1);
        if (rc == EXIT_SUCCESS) printf("[fault_inject] containment probes requested from anomaly_sidecar\n");
        return rc;
    }
    if (!strcmp(c, "clear")) {
        (void)sidecar_pulse(PG_PULSE_FAULT_EVENT, 0);
        (void)physical_fault(PG_FAULT_NONE, 0.0f);
        int fd = open(PG_SENSOR_PATH, O_RDWR);
        if (fd >= 0) {
            pg_fault_cmd_t cmd = { PG_FAULT_NONE, 0.0f };
            (void)devctl(fd, PG_DCMD_INJECT_FAULT, &cmd, sizeof(cmd), NULL);
            close(fd);
        }
        return EXIT_SUCCESS;
    }
    if (!strcmp(c, "status")) { print_status(); return EXIT_SUCCESS; }
    if (!strcmp(c, "json")) { print_json(); return EXIT_SUCCESS; }
    if (!strcmp(c, "probes")) {
        pg_ctrl_state_t st;
        memset(&st, 0, sizeof(st));
        read_ctrl(&st);
        printf("containment probes (round %u): %u/%u blocked\n", st.probe_rounds, st.probes_blocked, st.probes_run);
        for (unsigned i = 0; i < PG_MAX_PROBES; i++)
            printf("  %2u %-48s %s\n", i, pg_probe_names[i],
                   st.probe_rounds == 0 ? "-" : st.probe_errno[i] == PG_PROBE_DELIVERED_DOWNSTREAM
                   ? "delivered -> rejected by supervisor" : st.probe_errno[i] ? strerror(st.probe_errno[i]) : "SUCCEEDED");
        return EXIT_SUCCESS;
    }
    fprintf(stderr, "unknown command %s\n", c);
    return EXIT_FAILURE;
}
