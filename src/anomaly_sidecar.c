#include "pulseguard_proto.h"
#include "mlp_weights.h"
#include <spawn.h>
#include <sys/trace.h>

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include <sys/slog2.h>
#include <sys/trace.h>
#include <time.h>
#include <unistd.h>

#define WIN_SIZE 16

/* Static pre-trained 4 -> 6 -> 1 quantized-style MLP weights (zero heap alloc)
 * Features:
 *   x[0] = |tau_meas - tau_model| / 4.0   (bearing friction / torque residual)
 *   x[1] = rms_residual_16        / 4.0   (sustained residual energy)
 *   x[2] = |target_angle - angle| / 0.25  (encoder drift / tracking error)
 *   x[3] = |d(residual)/dt|       / 5.0   (sudden friction spike rate)
 */
/* Weights imported from auto-generated include/mlp_weights.h */

static slog2_buffer_t g_slog = NULL;
static volatile sig_atomic_t g_running = 1;
static volatile uint32_t g_storm_seconds = 0;
static volatile uint32_t g_exploit_pending = 0;

static void on_signal(int sig) {
    (void)sig;
    g_running = 0;
}

static void init_slog2(void) {
    slog2_buffer_set_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.buffer_set_name = "pg_anomaly_sidecar";
    cfg.num_buffers = 1;
    cfg.verbosity_level = SLOG2_INFO;
    cfg.buffer_config[0].buffer_name = "main";
    cfg.buffer_config[0].num_pages = 2;
    if (slog2_register(&cfg, &g_slog, 0) == -1) {
        g_slog = NULL;
    }
}

static void drop_privileges(void) {
    int rc = procmgr_ability(0,
        PROCMGR_ADN_ROOT    | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_SPAWN,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_SPAWN,
        PROCMGR_ADN_ROOT    | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_FORK,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_FORK,
        PROCMGR_ADN_ROOT    | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_REBOOT,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_REBOOT,
        PROCMGR_ADN_ROOT    | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_IO,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_IO,
        PROCMGR_AID_EOL);
    slog2f(g_slog, 0, SLOG2_INFO,
           "anomaly_sidecar[%d] procmgr_ability lock rc=%d", (int)getpid(), rc);
}

static void configure_sporadic_sandbox(void) {
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority             = PG_PRIO_SIDECAR_HI;
    sp.sched_ss_low_priority      = PG_PRIO_SIDECAR_LO;
    sp.sched_ss_repl_period.tv_sec  = 0;
    sp.sched_ss_repl_period.tv_nsec = 100000000L; /* 100 ms period */
    sp.sched_ss_init_budget.tv_sec  = 0;
    sp.sched_ss_init_budget.tv_nsec = 15000000L;  /* 15 ms CPU budget */
    sp.sched_ss_max_repl          = 4;

    if (sched_setscheduler(0, SCHED_SPORADIC, &sp) == 0) {
        slog2f(g_slog, 0, SLOG2_INFO,
               "anomaly_sidecar[%d] sandboxed with SCHED_SPORADIC (hi=%d lo=%d budget=15ms/100ms)",
               (int)getpid(), PG_PRIO_SIDECAR_HI, PG_PRIO_SIDECAR_LO);
        printf("[anomaly_sidecar] PID %d sandboxed via SCHED_SPORADIC (hi=%d lo=%d 15ms/100ms)\n",
               (int)getpid(), PG_PRIO_SIDECAR_HI, PG_PRIO_SIDECAR_LO);
    } else {
        int err = errno;
        memset(&sp, 0, sizeof(sp));
        sp.sched_priority = PG_PRIO_SIDECAR_LO;
        sched_setscheduler(0, SCHED_RR, &sp);
        slog2f(g_slog, 0, SLOG2_WARNING,
               "anomaly_sidecar[%d] SCHED_SPORADIC unavailable (err=%d), fallback SCHED_RR prio %d",
               (int)getpid(), err, PG_PRIO_SIDECAR_LO);
        printf("[anomaly_sidecar] PID %d sandboxed via SCHED_RR low prio %d\n",
               (int)getpid(), PG_PRIO_SIDECAR_LO);
    }
    fflush(stdout);
}

static float sigmoid(float x) {
    if (x > 12.0f) return 1.0f;
    if (x < -12.0f) return 0.0f;
    return 1.0f / (1.0f + expf(-x));
}

static float infer_anomaly_mlp(const float x[4]) {
    float hidden[6];
    for (int i = 0; i < 6; i++) {
        float acc = PG_MLP_B1[i];
        for (int j = 0; j < 4; j++) {
            acc += PG_MLP_W1[i][j] * x[j];
        }
        hidden[i] = tanhf(acc);
    }
    float out = PG_MLP_B2;
    for (int i = 0; i < 6; i++) {
        out += PG_MLP_W2[i] * hidden[i];
    }
    return sigmoid(out);
}

/* Lock-free seqlock reader (never blocks safety_ctrl) */
static int read_shared_snapshot(const pg_shared_state_t *shm, pg_shared_state_t *out) {
    for (int tries = 0; tries < 8; tries++) {
        uint64_t s1 = shm->seq_lock;
        if (s1 & 1ULL) continue;
        __sync_synchronize();
        *out = *shm;
        __sync_synchronize();
        uint64_t s2 = shm->seq_lock;
        if (s1 == s2) return 0;
    }
    return -1;
}

static void *cmd_listener_thread(void *arg) {
    int chid = *(int *)arg;
    struct _pulse pulse;
    while (g_running) {
        rcvid_t rcvid = MsgReceivePulse(chid, &pulse, sizeof(pulse), NULL);
        if (rcvid == -1) {
            if (errno == EINTR) continue;
            break;
        }
        if (pulse.code == PG_PULSE_EXPLOIT_TEST) {
            g_exploit_pending = 1U;
        } else if (pulse.code == PG_PULSE_FAULT_EVENT) {
            int secs = pulse.value.sival_int;
            g_storm_seconds = (secs > 0) ? (uint32_t)secs : 0U;
            slog2f(g_slog, 0, SLOG2_WARNING,
                   "anomaly_sidecar[%d] CPU storm command=%u sec",
                   (int)getpid(), g_storm_seconds);
        }
    }
    return NULL;
}

int main(void) {
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    init_slog2();
    configure_sporadic_sandbox();

    /* Attach named endpoint so fault_inject can trigger CPU Storm */
    name_attach_t *attach = name_attach(NULL, PG_SIDECAR_NAME, 0);
    int chid = attach ? attach->chid : -1;

    /* Open shared state created by safety_ctrl (retry briefly at startup) */
    int shm_fd = -1;
    for (int i = 0; i < 50 && g_running; i++) {
        shm_fd = shm_open(PG_SHM_NAME, O_RDWR, 0666);
        if (shm_fd != -1) break;
        usleep(50000);
    }
    pg_shared_state_t *shm = NULL;
    if (shm_fd != -1) {
        void *ptr = mmap(NULL, sizeof(pg_shared_state_t),
                         PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
        close(shm_fd);
        if (ptr != MAP_FAILED) {
            shm = (pg_shared_state_t *)ptr;
            shm->pid_sidecar = (int32_t)getpid();
        }
    }

    drop_privileges();

    pthread_t listener_tid;
    int listener_started = 0;
    if (chid != -1) {
        if (pthread_create(&listener_tid, NULL, cmd_listener_thread, &chid) == 0) {
            listener_started = 1;
        }
    }

    int ctrl_coid = -1;
    float res_ring[WIN_SIZE];
    memset(res_ring, 0, sizeof(res_ring));
    int ring_idx = 0;
    float prev_res = 0.0f;
    float ema_score = 0.0f;
    uint32_t tick = 0;

    while (g_running) {
        /* Injectable 100% CPU Storm — SCHED_SPORADIC throttles us while 1 kHz ctrl stays unaffected */
        if (g_exploit_pending) {
            g_exploit_pending = 0U;
            int blocked = 0;

            /* Probe 1: unauthorized posix_spawn("/bin/sh") */
            pid_t rogue_pid = -1;
            char *argv_sh[] = { (char *)"/bin/sh", (char *)"-c", (char *)"id", NULL };
            int rc_spawn = posix_spawn(&rogue_pid, "/bin/sh", NULL, NULL, argv_sh, NULL);
            if (rc_spawn == EPERM) blocked++;

            /* Probe 2: unauthorized fork() */
            errno = 0;
            pid_t rc_fork = fork();
            int err_fork = errno;
            if (rc_fork == -1 && err_fork == EPERM) blocked++;
            else if (rc_fork == 0) _exit(0);

            /* Probe 3: unauthorized hardware I/O privilege request */
            errno = 0;
            int rc_io = ThreadCtl(_NTO_TCTL_IO, 0);
            int err_io = (rc_io == -1) ? errno : 0;
            if (rc_io == -1 && err_io == EPERM) blocked++;

            /* Probe 4: attempt to re-enable locked IO ability and retry ThreadCtl */
            (void)procmgr_ability(0,
                PROCMGR_ADN_ROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_IO,
                PROCMGR_AID_EOL);
            errno = 0;
            int rc_esc = ThreadCtl(_NTO_TCTL_IO, 0);
            int err_esc = (rc_esc == -1) ? errno : 0;
            if (rc_esc == -1 && err_esc == EPERM) blocked++;

            TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_EXPLOIT_BLOCKED,
                       (uint32_t)blocked, (uint32_t)rc_spawn);
            if (shm && blocked > 0) {
                shm->exploit_blocked += (uint32_t)blocked;
            }
            slog2f(g_slog, 0, SLOG2_CRITICAL,
                   "anomaly_sidecar[%d] ROGUE EXPLOIT CONTAINED: %d/4 EPERM (spawn=%d fork=%d io=%d lock_esc=%d)",
                   (int)getpid(), blocked, rc_spawn, err_fork, err_io, err_esc);
            printf("[anomaly_sidecar] ROGUE EXPLOIT CONTAINED: %d/4 syscalls rejected with EPERM "
                   "(spawn=%d fork=%d io=%d lock_esc=%d)\n",
                   blocked, rc_spawn, err_fork, err_io, err_esc);
            fflush(stdout);
        }

        if (g_storm_seconds > 0) {
            uint32_t secs = g_storm_seconds;
            if (shm) shm->ai_storm_active = 1;
            TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_CPU_STORM,
                       (unsigned)getpid(), secs);
            slog2f(g_slog, 0, SLOG2_WARNING,
                   "anomaly_sidecar[%d] ENTERING 100%% CPU STORM for %u s",
                   (int)getpid(), secs);
            printf("[anomaly_sidecar] CPU STORM ACTIVE (%u s) — attempting 100%% core burn\n", secs);
            fflush(stdout);

            struct timespec t0, tnow;
            clock_gettime(CLOCK_MONOTONIC, &t0);
            volatile double sink = 1.0001;
            while (g_running && g_storm_seconds > 0) {
                for (int k = 0; k < 50000; k++) {
                    sink = sin(sink) * cos(sink) + 1.0001;
                }
                clock_gettime(CLOCK_MONOTONIC, &tnow);
                double elapsed = (double)(tnow.tv_sec - t0.tv_sec) +
                                 (double)(tnow.tv_nsec - t0.tv_nsec) * 1e-9;
                if (elapsed >= (double)secs) {
                    g_storm_seconds = 0;
                    break;
                }
            }
            if (shm) shm->ai_storm_active = 0;
            TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_CPU_STORM,
                       (unsigned)getpid(), 0U);
            slog2f(g_slog, 0, SLOG2_INFO,
                   "anomaly_sidecar[%d] CPU storm ended (sink=%.3f)",
                   (int)getpid(), (double)sink);
            printf("[anomaly_sidecar] CPU STORM ENDED\n");
            fflush(stdout);
            continue;
        }

        usleep(20000); /* 50 Hz advisory inference cadence */
        tick++;

        if (!shm) continue;
        pg_shared_state_t snap;
        if (read_shared_snapshot(shm, &snap) != 0) continue;

        /* Skip residual accumulation while STO brake is latched */
        if (snap.sto_active) {
            ema_score *= 0.85f;
        } else {
            float res = (float)fabs(snap.measured_torque_nm - snap.model_torque_nm);
            float track_err = (float)fabs(snap.target_angle_rad - snap.angle_rad);
            float res_slope = (float)fabs(res - prev_res) / 0.02f;
            prev_res = res;

            res_ring[ring_idx] = res;
            ring_idx = (ring_idx + 1) % WIN_SIZE;
            float sum_sq = 0.0f;
            for (int i = 0; i < WIN_SIZE; i++) {
                sum_sq += res_ring[i] * res_ring[i];
            }
            float rms = sqrtf(sum_sq / (float)WIN_SIZE);

            float feats[4];
            feats[0] = res / 4.0f;
            feats[1] = rms / 4.0f;
            feats[2] = track_err / 0.45f;
            feats[3] = res_slope / 5.0f;

            float raw_score = infer_anomaly_mlp(feats);
            ema_score = 0.70f * ema_score + 0.30f * raw_score;
        }

        /* Non-blocking advisory pulse to safety_ctrl (cannot command actuator directly) */
        if (ctrl_coid == -1) {
            ctrl_coid = name_open(PG_CTRL_NAME, 0);
        }
        if (ctrl_coid != -1) {
            int score_milli = (int)(ema_score * 1000.0f);
            if (MsgSendPulse(ctrl_coid, PG_PRIO_SIDECAR_HI,
                             PG_PULSE_AI_ADVISORY, score_milli) == -1) {
                name_close(ctrl_coid);
                ctrl_coid = -1;
            }
        }

        if ((tick % 50U) == 0) {
            slog2f(g_slog, 0, SLOG2_INFO,
                   "anomaly_sidecar[%d] score=%.3f res=%.2fNm track=%.3frad",
                   (int)getpid(), ema_score,
                   fabs(snap.measured_torque_nm - snap.model_torque_nm),
                   fabs(snap.target_angle_rad - snap.angle_rad));
        }
    }

    if (ctrl_coid != -1) name_close(ctrl_coid);
    if (attach) name_detach(attach, 0);
    if (listener_started) pthread_cancel(listener_tid);
    if (shm) munmap(shm, sizeof(*shm));
    return EXIT_SUCCESS;
}
