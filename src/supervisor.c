#include "pulseguard_proto.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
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
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

static slog2_buffer_t g_slog = NULL;
static volatile sig_atomic_t g_running = 1;
static volatile pid_t g_pid_sensor  = -1;
static volatile pid_t g_pid_ctrl    = -1;
static volatile pid_t g_pid_sidecar = -1;
static const char *g_bin_dir   = "/data/pulseguard/bin";
static const char *g_telem_host = "10.0.2.2";

static void on_signal(int sig) {
    (void)sig;
    g_running = 0;
}

static void init_slog2(void) {
    slog2_buffer_set_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.buffer_set_name = "pg_supervisor";
    cfg.num_buffers = 1;
    cfg.verbosity_level = SLOG2_INFO;
    cfg.buffer_config[0].buffer_name = "main";
    cfg.buffer_config[0].num_pages = 2;
    if (slog2_register(&cfg, &g_slog, 0) == -1) {
        g_slog = NULL;
    }
}

/* Supervisor keeps PROCMGR_AID_SPAWN (exclusive right to respawn) but locks out REBOOT */
static void lock_supervisor_abilities(void) {
    int rc = procmgr_ability(0,
        PROCMGR_ADN_ROOT    | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_REBOOT,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_REBOOT,
        PROCMGR_AID_EOL);
    slog2f(g_slog, 0, SLOG2_INFO,
           "supervisor[%d] procmgr_ability (SPAWN retained, REBOOT denied) rc=%d",
           (int)getpid(), rc);
}

static pid_t spawn_service(const char *name, char *const argv[]) {
    char path[256];
    snprintf(path, sizeof(path), "%s/%s", g_bin_dir, name);
    pid_t pid = -1;
    int rc = posix_spawn(&pid, path, NULL, NULL, argv, environ);
    if (rc != 0) {
        slog2f(g_slog, 0, SLOG2_ERROR,
               "supervisor[%d] posix_spawn(%s) failed: %s",
               (int)getpid(), path, strerror(rc));
        fprintf(stderr, "[supervisor] posix_spawn(%s) failed: %s\n", path, strerror(rc));
        return -1;
    }
    slog2f(g_slog, 0, SLOG2_INFO,
           "supervisor[%d] spawned %s -> PID %d",
           (int)getpid(), name, (int)pid);
    printf("[supervisor] spawned %-16s -> PID %d\n", name, (int)pid);
    fflush(stdout);
    return pid;
}

/* Handles non-blocking PG_PULSE_DRIVER_HUNG notifications from safety_ctrl */
static void *hang_pulse_thread(void *arg) {
    int chid = *(int *)arg;
    struct _pulse pulse;
    while (g_running) {
        rcvid_t rcvid = MsgReceivePulse(chid, &pulse, sizeof(pulse), NULL);
        if (rcvid == -1) {
            if (errno == EINTR) continue;
            break;
        }
        if (pulse.code == PG_PULSE_DRIVER_HUNG) {
            pid_t target = g_pid_sensor;
            if (target > 0) {
                slog2f(g_slog, 0, SLOG2_CRITICAL,
                       "supervisor[%d] received DRIVER_HUNG pulse -> killing hung sensor_rm PID %d",
                       (int)getpid(), (int)target);
                printf("[supervisor] DRIVER_HUNG pulse received -> SIGKILL hung sensor_rm PID %d\n",
                       (int)target);
                fflush(stdout);
                TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_DRIVER_RESPAWN,
                           (unsigned)target, 999U);
                kill(target, SIGKILL);
            }
        }
    }
    return NULL;
}

static void publish_supervisor_pid(void) {
    int fd = shm_open(PG_SHM_NAME, O_CREAT | O_RDWR, 0666);
    if (fd == -1) return;
    if (ftruncate(fd, (off_t)sizeof(pg_shared_state_t)) == 0) {
        pg_shared_state_t *shm = mmap(NULL, sizeof(pg_shared_state_t),
                                      PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (shm != MAP_FAILED) {
            shm->pid_supervisor = (int32_t)getpid();
            munmap(shm, sizeof(*shm));
        }
    }
    close(fd);
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--bin-dir") == 0 && i + 1 < argc) {
            g_bin_dir = argv[++i];
        } else if (strcmp(argv[i], "--host") == 0 && i + 1 < argc) {
            g_telem_host = argv[++i];
        }
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    init_slog2();

    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = PG_PRIO_SUPERVISOR;
    sched_setscheduler(0, SCHED_FIFO, &sp);

    name_attach_t *attach = name_attach(NULL, PG_SUPERVISOR_NAME, 0);
    if (!attach) {
        perror("name_attach(supervisor)");
        return EXIT_FAILURE;
    }

    lock_supervisor_abilities();
    publish_supervisor_pid();

    pthread_t pulse_tid;
    int chid = attach->chid;
    sigset_t mask, oldmask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &mask, &oldmask);
    pthread_create(&pulse_tid, NULL, hang_pulse_thread, &chid);
    pthread_sigmask(SIG_SETMASK, &oldmask, NULL);

    char *sensor_argv[]  = { "sensor_rm", NULL };
    char *ctrl_argv[]    = { "safety_ctrl", "--host", (char *)g_telem_host, NULL };
    char *sidecar_argv[] = { "anomaly_sidecar", NULL };

    g_pid_sensor = spawn_service("sensor_rm", sensor_argv);
    usleep(120000); /* Let /dev/pulseguard/sensor attach cleanly */
    g_pid_ctrl   = spawn_service("safety_ctrl", ctrl_argv);
    usleep(120000); /* Let shared state + pulseguard_ctrl attach */
    g_pid_sidecar = spawn_service("anomaly_sidecar", sidecar_argv);

    printf("[supervisor] PID %d supervising sensor=%d ctrl=%d sidecar=%d\n",
           (int)getpid(), (int)g_pid_sensor, (int)g_pid_ctrl, (int)g_pid_sidecar);
    fflush(stdout);

    /* Event-driven process crash detection via waitpid() */
    while (g_running) {
        int status = 0;
        pid_t dead = waitpid(-1, &status, 0);
        if (dead == -1) {
            if (errno == EINTR) continue;
            if (errno == ECHILD) {
                usleep(50000);
                continue;
            }
            break;
        }
        if (!g_running) break;

        if (dead == g_pid_sensor) {
            slog2f(g_slog, 0, SLOG2_CRITICAL,
                   "supervisor[%d] sensor_rm[%d] exited (status=0x%x) -> respawning immediately",
                   (int)getpid(), (int)dead, status);
            printf("[supervisor] CRASH DETECTED: sensor_rm[%d] died (0x%x) -> respawning via posix_spawn\n",
                   (int)dead, status);
            fflush(stdout);
            TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_DRIVER_RESPAWN,
                       (unsigned)dead, 1U);
            g_pid_sensor = spawn_service("sensor_rm", sensor_argv);
        } else if (dead == g_pid_sidecar) {
            slog2f(g_slog, 0, SLOG2_WARNING,
                   "supervisor[%d] anomaly_sidecar[%d] exited (status=0x%x) -> respawning",
                   (int)getpid(), (int)dead, status);
            g_pid_sidecar = spawn_service("anomaly_sidecar", sidecar_argv);
        } else if (dead == g_pid_ctrl) {
            slog2f(g_slog, 0, SLOG2_CRITICAL,
                   "supervisor[%d] safety_ctrl[%d] exited (status=0x%x) -> respawning",
                   (int)getpid(), (int)dead, status);
            g_pid_ctrl = spawn_service("safety_ctrl", ctrl_argv);
        }
    }

    /* Clean shutdown of managed children */
    if (g_pid_sidecar > 0) kill(g_pid_sidecar, SIGTERM);
    if (g_pid_ctrl > 0)    kill(g_pid_ctrl, SIGTERM);
    if (g_pid_sensor > 0)  kill(g_pid_sensor, SIGTERM);
    usleep(100000);
    while (waitpid(-1, NULL, WNOHANG) > 0) {}

    name_detach(attach, 0);
    pthread_cancel(pulse_tid);
    return EXIT_SUCCESS;
}
