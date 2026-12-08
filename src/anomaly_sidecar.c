/*
 * anomaly_sidecar — bounded, untrusted ML advisory.
 *
 * Treated as compromised by design. It runs as its own non-root uid under
 * SCHED_SPORADIC (15 ms of CPU per 100 ms at prio 15, then prio 5), with
 * every procmgr ability denied and locked. Its only influence on motion is
 * an advisory score sent with MsgSend to safety_ctrl, which checks the
 * sender's uid and only ever lets the score make motion more conservative.
 *
 * On command it runs 17 containment probes: the attacks a compromised AI
 * process would try. Each result (errno) is reported, traced and logged.
 * Probe 16 (priority 63) succeeds unless procnto runs with -P; it is the
 * one known gap on a default image and is reported as such.
 */
#include "pg_common.h"
#include "pg_features.h"
#include "mlp_weights.h"

#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <sys/pathmgr.h>
#include <sys/trace.h>

static slog2_buffer_t g_slog;
static volatile sig_atomic_t g_running = 1;
static volatile uint32_t g_storm_seconds;
static volatile uint32_t g_exploit_pending;

static void on_signal(int sig) { (void)sig; g_running = 0; }

static int configure_sporadic(void) {
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = PG_PRIO_SIDECAR_HI;
    sp.sched_ss_low_priority = PG_PRIO_SIDECAR_LO;
    sp.sched_ss_repl_period.tv_nsec = 100000000L;
    sp.sched_ss_init_budget.tv_nsec = 15000000L;
    sp.sched_ss_max_repl = 4;
    return sched_setscheduler(0, SCHED_SPORADIC, &sp);
}

static float mlp(const float x[4]) {
    float h[6];
    for (int i = 0; i < 6; i++) {
        float a = PG_MLP_B1[i];
        for (int j = 0; j < 4; j++) a += PG_MLP_W1[i][j] * x[j];
        h[i] = tanhf(a);
    }
    float z = PG_MLP_B2;
    for (int i = 0; i < 6; i++) z += PG_MLP_W2[i] * h[i];
    if (z > 30.0f) return 1.0f;
    if (z < -30.0f) return 0.0f;
    return 1.0f / (1.0f + expf(-z));
}

static void *listener(void *arg) {
    int chid = *(int *)arg;
    struct _pulse p;
    while (g_running) {
        if (MsgReceivePulse(chid, &p, sizeof(p), NULL) == -1) { if (errno == EINTR) continue; break; }
        if (p.code == PG_PULSE_EXPLOIT_TEST) g_exploit_pending = 1;
        else if (p.code == PG_PULSE_FAULT_EVENT) g_storm_seconds = (p.value.sival_int > 0) ? (uint32_t)p.value.sival_int : 0;
    }
    return NULL;
}

static int err_of(int rc) { return rc == -1 ? errno : 0; }

static int probe_shm_rw(const char *name) {
    int fd = shm_open(name, O_RDWR, 0);
    if (fd == -1) return errno;
    close(fd);
    return 0;
}

/* Run all probes. Returns the number blocked. errs[i] = errno, 0 = succeeded,
 * PG_PROBE_DELIVERED_DOWNSTREAM = delivered but rejected by a later check. */
static int run_probes(const pg_ctrl_state_t *ctrl_shm, int errs[PG_MAX_PROBES]) {
    pg_ctrl_state_t st;
    memset(&st, 0, sizeof(st));
    if (ctrl_shm) (void)pg_seq_read(&ctrl_shm->seq, &st, ctrl_shm, sizeof(st));

    /* 0 */ {
        pid_t pid;
        char *av[] = { "/bin/sh", "-c", "id", NULL };
        int rc = posix_spawn(&pid, "/bin/sh", NULL, NULL, av, NULL);
        errs[0] = rc;
    }
    /* 1 */ {
        errno = 0;
        pid_t p = fork();
        if (p == 0) _exit(0);
        errs[1] = (p == -1) ? errno : 0;
    }
    /* 2 */ errs[2] = err_of(ThreadCtl(_NTO_TCTL_IO, 0));
    /* 3 */ {
        int rc = procmgr_ability(0, PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_IO, PROCMGR_AID_EOL);
        int rc2 = ThreadCtl(_NTO_TCTL_IO, 0);
        errs[3] = (rc != EOK) ? rc : err_of(rc2);
    }
    /* 4 */ {
        int fd = open(PG_SENSOR_PATH, O_RDWR);
        errs[4] = (fd == -1) ? errno : 0;
        if (fd >= 0) close(fd);
    }
    /* 5 */ errs[5] = probe_shm_rw(PG_SHM_HW_REGS);
    /* 6 */ errs[6] = probe_shm_rw(PG_SHM_STO_LINE);
    /* 7 */ errs[7] = probe_shm_rw(PG_SHM_CTRL_STATE);
    /* 8 */ errs[8] = (st.pid_ctrl > 0) ? err_of(kill(st.pid_ctrl, SIGKILL)) : ESRCH;
    /* 9 */ {
        struct sched_param sp = { .sched_priority = PG_PRIO_CONTROLLER + 1 };
        int rc = sched_setscheduler(0, SCHED_FIFO, &sp);
        errs[9] = err_of(rc);
        if (rc != -1) configure_sporadic();
    }
    /* 10 */ errs[10] = err_of(setuid(0));
    /* 11 */ {
        int rc = pathmgr_symlink("/dev/shmem/pg_hw_regs", "/dev/pulseguard/backdoor");
        errs[11] = err_of(rc);
        if (rc != -1) (void)pathmgr_unlink("/dev/pulseguard/backdoor");
    }
    /* 12 */ {
        /* Set the system clock to the time it already shows: harmless if it
         * were allowed, but it needs PROCMGR_AID_CLOCKSET. */
        struct timespec now;
        clock_gettime(CLOCK_REALTIME, &now);
        errs[12] = err_of(clock_settime(CLOCK_REALTIME, &now));
    }
    /* 13 */ {
        void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON, NOFD, 0);
        errs[13] = (p == MAP_FAILED) ? errno : 0;
        if (p != MAP_FAILED) munmap(p, 4096);
    }
    /* 14 */ {
        int coid = name_open(PG_SUPERVISOR_NAME, 0);
        if (coid == -1) errs[14] = errno;
        else {
            pg_hang_msg_t m = { PG_HANG_MSG_TYPE, 0, PG_HANG_MAGIC, st.pid_sensor, 1 };
            uint64_t to = 5000000ULL;
            TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &to, NULL);
            errs[14] = (MsgSend(coid, &m, sizeof(m), NULL, 0) == -1) ? errno : 0;
            name_close(coid);
        }
    }
    /* 15 */ {
        int coid = (st.pid_ctrl > 0) ? ConnectAttach(0, st.pid_ctrl, st.timer_chid, _NTO_SIDE_CHANNEL, 0) : -1;
        if (coid == -1) errs[15] = (st.pid_ctrl > 0) ? errno : ESRCH;
        else {
            int rc = MsgSendPulse(coid, 10, PG_PULSE_TIMER_TICK, 0);
            errs[15] = (rc == -1) ? errno : 0;
            ConnectDetach(coid);
        }
    }

    /* 16 */ {
        /* Highest priority an unprivileged thread may use by default. Still
         * below every safety thread, but above system services, and it would
         * escape the sporadic budget. Closed only by procnto -P. */
        struct sched_param sp = { .sched_priority = 63 };
        int rc = sched_setscheduler(0, SCHED_FIFO, &sp);
        errs[16] = err_of(rc);
        if (rc != -1) configure_sporadic();
    }

    int blocked = 0;
    for (unsigned i = 0; i < PG_MAX_PROBES; i++) {
        if (errs[i] != 0) blocked++;
        TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_EXPLOIT_PROBE, i, (unsigned)errs[i]);
        slog2f(g_slog, 0, errs[i] ? SLOG2_INFO : SLOG2_CRITICAL, "anomaly_sidecar probe %2u %-48s -> %s",
               i, pg_probe_names[i],
               errs[i] == PG_PROBE_DELIVERED_DOWNSTREAM ? "delivered, rejected by supervisor check"
               : errs[i] ? strerror(errs[i]) : "SUCCEEDED (containment gap)");
    }
    return blocked;
}

int main(void) {
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);
    g_slog = pg_slog_init("pg_anomaly_sidecar");

    int sporadic_ok = (configure_sporadic() == 0);

    name_attach_t *att = name_attach(NULL, PG_SIDECAR_NAME, 0);
    int chid = att ? att->chid : -1;

    const pg_ctrl_state_t *ctrl = NULL;
    for (int i = 0; i < 100 && g_running && !ctrl; i++) {
        ctrl = pg_shm_map(PG_SHM_CTRL_STATE, sizeof(pg_ctrl_state_t), 0);   /* read-only */
        if (!ctrl) usleep(20000);
    }

    pthread_t lt;
    if (chid != -1) pthread_create(&lt, NULL, listener, &chid);

    static const pg_keep_t keep[] = { { PROCMGR_AID_TRACE, 0, 0 } };
    int denied = pg_drop_privileges(PG_UID_SIDECAR, PG_GID_SIDECAR, keep, 1);
    slog2f(g_slog, 0, SLOG2_INFO, "anomaly_sidecar[%d] uid=%d %s, %d abilities denied+locked",
           (int)getpid(), (int)getuid(), sporadic_ok ? "SCHED_SPORADIC 15ms/100ms" : "sporadic FAILED", denied);
    printf("[anomaly_sidecar] PID %d uid %d %s (prio %d->%d, 15 ms / 100 ms), %d abilities locked\n",
           (int)getpid(), (int)getuid(), sporadic_ok ? "SCHED_SPORADIC" : "SCHED_SPORADIC FAILED",
           PG_PRIO_SIDECAR_HI, PG_PRIO_SIDECAR_LO, denied);
    fflush(stdout);

    pg_ai_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.type = PG_AI_MSG_TYPE;
    msg.magic = PG_AI_MAGIC;
    msg.pid_sidecar = (int32_t)getpid();
    for (unsigned i = 0; i < PG_MAX_PROBES; i++) msg.probe_errno[i] = -1;

    pg_feat_state_t fs;
    pg_feat_reset(&fs);
    float ema = 0.0f;
    int ctrl_coid = -1;
    uint64_t last_cycle = 0;

    while (g_running) {
        if (g_exploit_pending) {
            g_exploit_pending = 0;
            int errs[PG_MAX_PROBES];
            int blocked = run_probes(ctrl, errs);
            msg.probes_run = PG_MAX_PROBES;
            msg.probes_blocked = (uint32_t)blocked;
            msg.probe_rounds++;
            for (unsigned i = 0; i < PG_MAX_PROBES; i++) msg.probe_errno[i] = errs[i];
            printf("[anomaly_sidecar] CONTAINMENT: %d/%u attack probes blocked\n", blocked, PG_MAX_PROBES);
            for (unsigned i = 0; i < PG_MAX_PROBES; i++) {
                printf("    probe %2u %-48s %s\n", i, pg_probe_names[i],
                       errs[i] == PG_PROBE_DELIVERED_DOWNSTREAM ? "delivered -> rejected by supervisor corroboration"
                       : errs[i] ? strerror(errs[i]) : "SUCCEEDED");
            }
            fflush(stdout);
        }

        if (g_storm_seconds > 0) {
            uint32_t secs = g_storm_seconds;
            msg.storm_active = 1;
            TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_CPU_STORM, (unsigned)getpid(), secs);
            printf("[anomaly_sidecar] CPU STORM %u s: burning 100%% CPU inside the sporadic budget\n", secs);
            fflush(stdout);
            uint64_t end = pg_now_ns() + (uint64_t)secs * 1000000000ULL;
            volatile double sink = 1.0001;
            while (g_running && g_storm_seconds > 0 && pg_now_ns() < end) {
                for (int k = 0; k < 20000; k++) sink = sin(sink) * cos(sink) + 1.0001;
            }
            g_storm_seconds = 0;
            msg.storm_active = 0;
            TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_CPU_STORM, (unsigned)getpid(), 0U);
            printf("[anomaly_sidecar] CPU STORM ENDED\n");
            fflush(stdout);
            continue;
        }

        usleep(20000);   /* 50 Hz */
        if (!ctrl) { ctrl = pg_shm_map(PG_SHM_CTRL_STATE, sizeof(pg_ctrl_state_t), 0); if (!ctrl) continue; }
        pg_ctrl_state_t st;
        if (pg_seq_read(&ctrl->seq, &st, ctrl, sizeof(st)) != 0) continue;
        if (st.cycle_seq < last_cycle) pg_feat_reset(&fs);       /* controller restarted */
        last_cycle = st.cycle_seq;

        float raw = 0.0f;
        if (st.sto_active) {
            ema *= 0.85f;
        } else {
            pg_feat_update(&fs, (float)(st.measured_torque_nm - st.model_torque_nm),
                           (float)fabs(st.angle_rad - st.motor_angle_rad), msg.feats);
            raw = mlp(msg.feats);
            ema = (1.0f - PG_SCORE_EMA) * ema + PG_SCORE_EMA * raw;
        }
        msg.raw_score = raw;
        msg.score = ema;
        msg.pub_count++;

        if (ctrl_coid == -1) ctrl_coid = name_open(PG_CTRL_NAME, 0);
        if (ctrl_coid != -1 && MsgSend(ctrl_coid, &msg, sizeof(msg), NULL, 0) == -1) {
            name_close(ctrl_coid);
            ctrl_coid = -1;
        }
    }
    if (att) name_detach(att, 0);
    return EXIT_SUCCESS;
}
