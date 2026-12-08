/*
 * supervisor — starts and restarts every PulseGuard-RT process.
 *
 *   - Starts joint_hw, sensor_rm, safety_ctrl, anomaly_sidecar in order,
 *     waiting for each one's resource to appear instead of sleeping blindly.
 *   - waitpid() detects crashes; the dead service is restarted at once.
 *   - A watch thread on a named channel takes hang reports (messages). A
 *     report is acted on only if (1) the sender is safety_ctrl's uid and
 *     pid, and (2) safety_ctrl's own read-only state shows the same hang.
 *     Anything else is logged and refused.
 *   - Crash-loop guard: more than 5 restarts of one service within 10 s
 *     stops restarting it. The system then stays in STO, which is safe.
 *   - If a security policy is loaded, children are spawned with their
 *     secpol types (pg_joint_hw_t, ...), so the kernel enforces the policy.
 */
#include "pg_common.h"

#include <pthread.h>
#include <sched.h>
#include <secpol/secpol.h>
#include <signal.h>
#include <spawn.h>
#include <sys/dispatch.h>
#include <sys/iomsg.h>
#include <sys/neutrino.h>
#include <sys/trace.h>
#include <sys/wait.h>

extern char **environ;

#define CRASHLOOP_MAX     5
#define CRASHLOOP_WINDOW  10000000000ULL

typedef struct {
    const char *name;
    const char *type;      /* secpol type */
    int start_prio;        /* priority the child is created at */
    char *argv[6];
    volatile pid_t pid;
    uint64_t restarts_ns[CRASHLOOP_MAX];
    unsigned restart_idx;
    int locked_out;
    volatile uint32_t *counter;
} service_t;

static slog2_buffer_t g_slog;
static volatile sig_atomic_t g_running = 1;
static const char *g_bin_dir = "/data/pulseguard/bin";
static const char *g_host = "10.0.2.2";
static pg_sup_state_t *g_sup;
static int g_use_secpol;
static secpol_file_t *g_policy;

static service_t g_svc[4] = {
    { "joint_hw",        "pg_joint_hw_t",    PG_PRIO_JOINT_HW,   { "joint_hw", NULL }, -1, {0}, 0, 0, NULL },
    { "sensor_rm",       "pg_sensor_rm_t",   PG_PRIO_SENSOR_RM,  { "sensor_rm", NULL }, -1, {0}, 0, 0, NULL },
    { "safety_ctrl",     "pg_safety_ctrl_t", PG_PRIO_CONTROLLER, { "safety_ctrl", "--host", NULL, NULL }, -1, {0}, 0, 0, NULL },
    { "anomaly_sidecar", "pg_sidecar_t",     PG_PRIO_SIDECAR_HI, { "anomaly_sidecar", NULL }, -1, {0}, 0, 0, NULL },
};
enum { SVC_HW = 0, SVC_DRV = 1, SVC_CTRL = 2, SVC_AI = 3 };

static void on_signal(int sig) { (void)sig; g_running = 0; }

static void publish_pids(void) {
    g_sup->pid_joint_hw = g_svc[SVC_HW].pid;
    g_sup->pid_sensor = g_svc[SVC_DRV].pid;
    g_sup->pid_ctrl = g_svc[SVC_CTRL].pid;
    g_sup->pid_sidecar = g_svc[SVC_AI].pid;
}

static pid_t spawn_service(service_t *s) {
    char path[256];
    snprintf(path, sizeof(path), "%s/%s", g_bin_dir, s->name);
    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    /* Never let a child inherit the supervisor's priority: an untrusted
     * child starts at its own (low) priority from its first instruction. */
    struct sched_param sp = { .sched_priority = s->start_prio };
    posix_spawnattr_setschedpolicy(&attr, SCHED_FIFO);
    posix_spawnattr_setschedparam(&attr, &sp);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSCHEDULER | POSIX_SPAWN_SETSCHEDPARAM);
    if (g_use_secpol) {
        if (secpol_posix_spawnattr_settypeid(g_policy, &attr, s->type, SECPOL_TYPE_NAME) == -1) {
            slog2f(g_slog, 0, SLOG2_ERROR, "supervisor: no secpol type %s: %s", s->type, strerror(errno));
        }
    }
    pid_t pid = -1;
    int rc = posix_spawn(&pid, path, NULL, &attr, s->argv, environ);
    posix_spawnattr_destroy(&attr);
    if (rc != 0) {
        slog2f(g_slog, 0, SLOG2_ERROR, "supervisor: posix_spawn(%s) failed: %s", path, strerror(rc));
        fprintf(stderr, "[supervisor] posix_spawn(%s) failed: %s\n", path, strerror(rc));
        return -1;
    }
    slog2f(g_slog, 0, SLOG2_INFO, "supervisor: spawned %s pid %d%s%s", s->name, (int)pid,
           g_use_secpol ? " type " : "", g_use_secpol ? s->type : "");
    printf("[supervisor] spawned %-16s -> PID %d%s%s\n", s->name, (int)pid,
           g_use_secpol ? "  secpol type " : "", g_use_secpol ? s->type : "");
    fflush(stdout);
    s->pid = pid;
    publish_pids();
    return pid;
}

static int wait_for_path(const char *path, int timeout_ms) {
    struct stat st;
    for (int t = 0; t < timeout_ms; t += 5) {
        if (stat(path, &st) == 0) return 0;
        usleep(5000);
    }
    return -1;
}

/* ---------- Hang watch thread ---------- */
static void reject(rcvid_t rcvid, int err, pid_t claimed, const char *why, int uid) {
    g_sup->forged_hang_rejected++;
    TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_FORGED_REJECTED, (unsigned)claimed, (unsigned)uid);
    slog2f(g_slog, 0, SLOG2_WARNING, "supervisor: REJECTED hang report (claimed pid %d, sender uid %d): %s",
           (int)claimed, uid, why);
    printf("[supervisor] REJECTED hang report from uid %d (claimed pid %d): %s\n", uid, (int)claimed, why);
    fflush(stdout);
    MsgError(rcvid, err);
}

static void *watch_thread(void *arg) {
    name_attach_t *att = arg;
    const pg_ctrl_state_t *ctrl = NULL;
    union { struct _pulse pulse; uint16_t type; pg_hang_msg_t hang; uint8_t raw[256]; } m;
    struct _msg_info info;
    while (g_running) {
        rcvid_t rcvid = MsgReceive(att->chid, &m, sizeof(m), &info);
        if (rcvid == -1) {
            if (errno == EINTR) continue;
            break;
        }
        if (rcvid == 0) {
            if (m.pulse.code == _PULSE_CODE_DISCONNECT) ConnectDetach(m.pulse.scoid);
            continue;
        }
        if (m.type == _IO_CONNECT) { MsgReply(rcvid, EOK, NULL, 0); continue; }
        if (m.type != PG_HANG_MSG_TYPE || (size_t)info.msglen < sizeof(pg_hang_msg_t) || m.hang.magic != PG_HANG_MAGIC) {
            MsgError(rcvid, ENOSYS);
            continue;
        }
        pid_t claimed = (pid_t)m.hang.driver_pid;
        struct _client_info ci;
        int uid = (ConnectClientInfo(info.scoid, &ci, 0) == -1) ? -1 : (int)ci.cred.euid;

        /* Layer 1: identity. Only the controller's uid may report a hang. */
        if (uid != PG_UID_CTRL || info.pid != g_svc[SVC_CTRL].pid) {
            reject(rcvid, EACCES, claimed, "sender is not safety_ctrl", uid);
            continue;
        }
        if (claimed <= 0 || claimed != g_svc[SVC_DRV].pid) {   /* stale: already replaced */
            MsgReply(rcvid, EOK, NULL, 0);
            continue;
        }
        /* Layer 2: corroboration. The controller's own published state must agree. */
        if (!ctrl) ctrl = pg_shm_map(PG_SHM_CTRL_STATE, sizeof(pg_ctrl_state_t), 0);
        pg_ctrl_state_t st;
        int corroborated = ctrl && pg_seq_read(&ctrl->seq, &st, ctrl, sizeof(st)) == 0
                        && st.magic == PG_CTRL_MAGIC
                        && st.pid_ctrl == g_svc[SVC_CTRL].pid
                        && st.sto_active && st.sto_reason == PG_STO_DRIVER_HANG
                        && st.hang_reports > 0
                        && (pid_t)st.hung_driver_pid == claimed;
        if (!corroborated) {
            reject(rcvid, EINVAL, claimed, "controller state does not show this hang", uid);
            continue;
        }
        MsgReply(rcvid, EOK, NULL, 0);
        g_sup->hang_kills++;
        TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_HANG_KILL, (unsigned)claimed, 0U);
        slog2f(g_slog, 0, SLOG2_CRITICAL, "supervisor: corroborated hang of sensor_rm %d -> SIGKILL", (int)claimed);
        printf("[supervisor] DRIVER_HUNG corroborated -> SIGKILL hung sensor_rm PID %d\n", (int)claimed);
        fflush(stdout);
        kill(claimed, SIGKILL);
    }
    return NULL;
}

/* ---------- Controller stall watch ----------
 * waitpid() only sees death. A controller that is alive but not cycling
 * (stopped, livelocked, starved) is caught here: its published cycle counter
 * must advance. The drive's own watchdog has already cut torque by then;
 * this restores service. */
static void *stall_thread(void *arg) {
    (void)arg;
    const pg_ctrl_state_t *ctrl = NULL;
    uint64_t last_seq = 0, last_change = pg_now_ns();
    pid_t last_pid = -1;
    while (g_running) {
        usleep(5000);
        if (!ctrl) { ctrl = pg_shm_map(PG_SHM_CTRL_STATE, sizeof(pg_ctrl_state_t), 0); continue; }
        uint64_t seq = __atomic_load_n(&ctrl->cycle_seq, __ATOMIC_RELAXED);
        pid_t pid = g_svc[SVC_CTRL].pid;
        uint64_t now = pg_now_ns();
        if (seq != last_seq || pid != last_pid) { last_seq = seq; last_pid = pid; last_change = now; continue; }
        if (pid > 0 && now - last_change > (uint64_t)PG_CTRL_STALL_MS * 1000000ULL) {
            unsigned stall_ms = (unsigned)((now - last_change) / 1000000ULL);
            g_sup->ctrl_stall_kills++;
            TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_CTRL_STALL_KILL, (unsigned)pid, stall_ms);
            slog2f(g_slog, 0, SLOG2_CRITICAL, "supervisor: safety_ctrl %d stalled %u ms -> SIGKILL", (int)pid, stall_ms);
            printf("[supervisor] CONTROLLER STALLED %u ms (alive, not cycling) -> SIGKILL PID %d\n", stall_ms, (int)pid);
            fflush(stdout);
            kill(pid, SIGKILL);
            last_change = now;
        }
    }
    return NULL;
}

static int crashloop_check(service_t *s) {
    uint64_t now = pg_now_ns();
    uint64_t oldest = s->restarts_ns[s->restart_idx % CRASHLOOP_MAX];
    s->restarts_ns[s->restart_idx % CRASHLOOP_MAX] = now;
    s->restart_idx++;
    if (s->restart_idx >= CRASHLOOP_MAX && oldest && now - oldest < CRASHLOOP_WINDOW) {
        s->locked_out = 1;
        g_sup->crashloop_lockouts++;
        slog2f(g_slog, 0, SLOG2_CRITICAL,
               "supervisor: %s crashed %d times in 10 s -> NOT restarting; system holds STO",
               s->name, CRASHLOOP_MAX);
        printf("[supervisor] CRASH LOOP: %s restarted %d times in 10 s -> giving up, system stays in STO\n",
               s->name, CRASHLOOP_MAX);
        fflush(stdout);
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--bin-dir") && i + 1 < argc) g_bin_dir = argv[++i];
        else if (!strcmp(argv[i], "--host") && i + 1 < argc) g_host = argv[++i];
    }
    g_svc[SVC_CTRL].argv[2] = (char *)g_host;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    g_slog = pg_slog_init("pg_supervisor");
    struct sched_param sp = { .sched_priority = PG_PRIO_SUP_SPAWN };
    sched_setscheduler(0, SCHED_FIFO, &sp);

    g_sup = pg_shm_create(PG_SHM_SUP_STATE, sizeof(*g_sup), 0644, 0, 0);
    if (!g_sup) { perror("sup shm"); return EXIT_FAILURE; }
    memset(g_sup, 0, sizeof(*g_sup));
    g_sup->pid_supervisor = (int32_t)getpid();
    g_svc[SVC_HW].counter = &g_sup->respawn_joint_hw;
    g_svc[SVC_DRV].counter = &g_sup->respawn_sensor;
    g_svc[SVC_CTRL].counter = &g_sup->respawn_ctrl;
    g_svc[SVC_AI].counter = &g_sup->respawn_sidecar;

    /* Security policy in force? Look where mkqnximage puts it: /proc/boot for
     * --secpol=secure, /data/var/secpol for --secpol=develop. */
    static const char *const pol_paths[] = { "/proc/boot/secpol.bin", "/data/var/secpol/secpol.bin" };
    for (unsigned i = 0; i < 2 && !g_use_secpol; i++) {
        if (access(pol_paths[i], R_OK) != 0) continue;
        secpol_file_t *pol = secpol_open(pol_paths[i], SECPOL_USE_AS_DEFAULT);
        if (!pol && errno == EBUSY) pol = secpol_open(pol_paths[i], 0);
        if (pol && secpol_get_type_id(pol, "pg_safety_ctrl_t") != (uint32_t)-1 &&
            secpol_get_type_id(pol, "pg_safety_ctrl_t") != 0) {
            g_policy = pol;
            g_use_secpol = 1;
            printf("[supervisor] security policy %s: children get pg_*_t types\n", pol_paths[i]);
        } else if (pol) {
            secpol_close(pol);
        }
    }
    g_sup->secpol_types = (uint32_t)g_use_secpol;

    /* Hang reports arrive on a named channel (QNX refuses non-root pulses to
     * a root process's unnamed channel). The watch thread runs at the
     * reporter's priority: 70 for safety_ctrl, at most 63 for anyone
     * unprivileged. */
    /* A previous supervisor may still be shutting down (it gives its children
     * 200 ms to exit) and hold the name: retry for up to 3 s. */
    name_attach_t *watch_att = NULL;
    for (int t = 0; t < 60 && !watch_att; t++) {
        watch_att = name_attach(NULL, PG_SUPERVISOR_NAME, 0);
        if (!watch_att && errno == EEXIST) usleep(50000);
        else if (!watch_att) break;
    }
    if (!watch_att) { perror("name_attach(supervisor)"); return EXIT_FAILURE; }
    g_sup->watch_chid = watch_att->chid;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    g_sup->magic = PG_SUP_MAGIC;

    pthread_t wt;
    pthread_attr_t a;
    pthread_attr_init(&a);
    struct sched_param wsp = { .sched_priority = PG_PRIO_SUP_WATCH };
    pthread_attr_setinheritsched(&a, PTHREAD_EXPLICIT_SCHED);
    pthread_attr_setschedpolicy(&a, SCHED_FIFO);
    pthread_attr_setschedparam(&a, &wsp);
    sigset_t mask, old;
    sigemptyset(&mask);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &mask, &old);
    pthread_create(&wt, &a, watch_thread, watch_att);
    pthread_t stt;
    pthread_create(&stt, &a, stall_thread, NULL);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    pthread_attr_destroy(&a);

    /* The supervisor stays root (it must spawn root children that then drop
     * their own privileges), but gives up everything it does not use. */
    {
        static const unsigned need[] = {
            PROCMGR_AID_SPAWN, PROCMGR_AID_SIGNAL, PROCMGR_AID_PRIORITY, PROCMGR_AID_WAIT,
            PROCMGR_AID_SETTYPEID, PROCMGR_AID_TRACE, PROCMGR_AID_PROT_EXEC, PROCMGR_AID_MAP_FIXED,
            PROCMGR_AID_SPAWN_SETUID, PROCMGR_AID_SPAWN_SETGID, PROCMGR_AID_PATHSPACE,
            PROCMGR_AID_SETUID, PROCMGR_AID_SETGID,          /* children drop to their own uid */
            PROCMGR_AID_PUBLIC_CHANNEL, PROCMGR_AID_CHANNEL_CONNECT, PROCMGR_AID_XPROCESS_QUERY,
            PROCMGR_AID_GETID, PROCMGR_AID_MEM_LOCK, PROCMGR_AID_RLIMIT, PROCMGR_AID_SESSION,
            PROCMGR_AID_PGRP, PROCMGR_AID_UMASK, PROCMGR_AID_CHILD_NEWAPP, PROCMGR_AID_SIGEV_THREAD,
            PROCMGR_AID_HIGH_RESOLUTION_TIMER, PROCMGR_AID_TIMER, PROCMGR_AID_SCHEDULE,
        };
        int denied = 0;
        for (unsigned id = 0; id <= PROCMGR_AID_MAX; id++) {
            int keep = 0;
            for (unsigned k = 0; k < sizeof(need) / sizeof(need[0]); k++) if (need[k] == id) keep = 1;
            if (keep) continue;
            if (procmgr_ability(0, PROCMGR_ADN_ROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | id,
                                   PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | id,
                                   PROCMGR_AID_EOL) == EOK) denied++;
        }
        slog2f(g_slog, 0, SLOG2_INFO, "supervisor[%d] root, %d abilities denied+locked (REBOOT, IO, MEM_PHYS, ...)",
               (int)getpid(), denied);
        printf("[supervisor] PID %d: %d abilities denied+locked (incl. REBOOT, IO, MEM_PHYS, INTERRUPT); secpol types %s\n",
               (int)getpid(), denied, g_use_secpol ? "ON" : "off (no policy loaded)");
        fflush(stdout);
    }

    spawn_service(&g_svc[SVC_HW]);
    for (int t = 0; t < 400; t++) {
        const pg_hw_regs_t *r = pg_shm_map(PG_SHM_HW_REGS, sizeof(pg_hw_regs_t), 0);
        int ok = r && r->magic == PG_HW_MAGIC;
        if (r) munmap((void *)r, sizeof(*r));
        if (ok) break;
        usleep(5000);
    }
    spawn_service(&g_svc[SVC_DRV]);
    if (wait_for_path(PG_SENSOR_PATH, 2000) != 0) fprintf(stderr, "[supervisor] %s did not appear\n", PG_SENSOR_PATH);
    spawn_service(&g_svc[SVC_CTRL]);
    for (int t = 0; t < 400; t++) {
        const pg_ctrl_state_t *c = pg_shm_map(PG_SHM_CTRL_STATE, sizeof(pg_ctrl_state_t), 0);
        int ok = c && c->magic == PG_CTRL_MAGIC && c->pid_ctrl == g_svc[SVC_CTRL].pid;
        if (c) munmap((void *)c, sizeof(*c));
        if (ok) break;
        usleep(5000);
    }
    spawn_service(&g_svc[SVC_AI]);
    printf("[supervisor] PID %d supervising hw=%d drv=%d ctrl=%d ai=%d\n", (int)getpid(),
           (int)g_svc[SVC_HW].pid, (int)g_svc[SVC_DRV].pid, (int)g_svc[SVC_CTRL].pid, (int)g_svc[SVC_AI].pid);
    fflush(stdout);

    while (g_running) {
        int status = 0;
        pid_t dead = waitpid(-1, &status, 0);
        if (dead == -1) {
            if (errno == EINTR) continue;
            if (errno == ECHILD) { usleep(50000); continue; }
            break;
        }
        if (!g_running) break;
        for (int i = 0; i < 4; i++) {
            service_t *s = &g_svc[i];
            if (dead != s->pid) continue;
            uint32_t ev = (i == SVC_CTRL) ? PG_TRACE_CTRL_RESPAWN : PG_TRACE_DRIVER_RESPAWN;
            slog2f(g_slog, 0, SLOG2_CRITICAL, "supervisor: %s[%d] exited status=0x%x", s->name, (int)dead, status);
            printf("[supervisor] CRASH DETECTED: %s[%d] died (status 0x%x) -> restarting\n", s->name, (int)dead, status);
            fflush(stdout);
            s->pid = -1;
            publish_pids();
            if (s->locked_out || crashloop_check(s) != 0) break;
            pid_t np = spawn_service(s);
            if (np > 0) {
                (*s->counter)++;
                TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, ev, (unsigned)np, (unsigned)dead);
            }
            break;
        }
    }

    for (int i = 3; i >= 0; i--) if (g_svc[i].pid > 0) kill(g_svc[i].pid, SIGTERM);
    usleep(200000);
    for (int i = 3; i >= 0; i--) if (g_svc[i].pid > 0) kill(g_svc[i].pid, SIGKILL);
    while (waitpid(-1, NULL, WNOHANG) > 0) {}
    return EXIT_SUCCESS;
}
