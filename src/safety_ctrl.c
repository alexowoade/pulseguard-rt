/*
 * safety_ctrl — 1 kHz hard real-time safety controller.
 *
 * Threads (all created before privileges are dropped):
 *   rt     prio 70  1 kHz loop on a private, fixed-priority channel. Never
 *                   blocks on another process: every external call has a
 *                   bounded wait.
 *   io     prio 70  does the MsgSendv to the driver. If the driver hangs,
 *                   only this thread is stuck; rt engages STO through the
 *                   independent STO line and keeps running.
 *   adv    floats   receives AI advisories with MsgSend, checks the sender's
 *                   uid, runs at the sender's priority (QNX priority
 *                   inheritance charges the AI for its own messages).
 *   telem  prio 20  UDP telemetry, stdout logging. Keeps the network stack
 *                   and file I/O out of the real-time path.
 *
 * Safety rules:
 *   - Any driver error -> STO in the same cycle, through the STO line (not
 *     through the driver). A reply missing its 500 us budget twice in a row
 *     (worst case 1.5 ms) -> STO. One late reply is tolerated.
 *   - Envelope breach (angle, velocity, torque) -> latched STO.
 *   - Joint and motor encoders disagree by > 5 mrad for 10 ms -> STO until
 *     they agree again (deterministic; this beat the MLP on drift).
 *   - The AI can only make motion more conservative. A fresh score >= 0.70
 *     derates; derating clears only after 500 ms of fresh scores < 0.35;
 *     a stale or missing AI changes nothing.
 */
#include "pg_common.h"
#include "pg_control_law.h"

#include <arpa/inet.h>
#include <math.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <signal.h>
#include <sys/dispatch.h>
#include <sys/iomsg.h>
#include <sys/neutrino.h>
#include <sys/socket.h>
#include <sys/syspage.h>
#include <sys/trace.h>

static slog2_buffer_t g_slog;
static volatile sig_atomic_t g_running = 1;
static void on_signal(int sig) { (void)sig; g_running = 0; }

static pg_ctrl_state_t *g_state;
static pg_sto_line_t   *g_sto;
static double g_cps;

/* ---------------- I/O thread ---------------- */
static sem_t g_io_req;
static pg_step_io_t g_io_buf;
static volatile int g_io_err;
static volatile uint64_t g_io_req_seq, g_io_resp_seq;
static volatile int g_io_fd = -1;
static volatile int g_io_phase;            /* 0 idle, 1 opening, 2 transaction */
static volatile uint32_t g_io_conn_ok;     /* good replies on the current connection */

static int step_ipc(int fd, pg_step_io_t *io) {
    io_devctl_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.i.type = _IO_DEVCTL;
    hdr.i.combine_len = sizeof(hdr.i);
    hdr.i.dcmd = PG_DCMD_STEP_AND_READ;
    hdr.i.nbytes = sizeof(*io);
    iov_t siov[2], riov[2];
    SETIOV(&siov[0], &hdr.i, sizeof(hdr.i));
    SETIOV(&siov[1], io, sizeof(*io));
    SETIOV(&riov[0], &hdr.o, sizeof(hdr.o));
    SETIOV(&riov[1], io, sizeof(*io));
    uint64_t to = PG_IPC_TIMEOUT_NS;
    TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &to, NULL);
    if (MsgSendv(fd, siov, 2, riov, 2) == -1) return errno;
    if (hdr.o.ret_val != 0) return (int)hdr.o.ret_val;
    return 0;
}

static void *io_thread(void *arg) {
    (void)arg;
    while (g_running) {
        if (sem_wait(&g_io_req) == -1) continue;
        uint64_t seq = g_io_req_seq;
        int err;
        if (g_io_fd < 0) {
            g_io_phase = 1;
            int fd = open(PG_SENSOR_PATH, O_RDWR);   /* may block on a stuck driver: only we wait */
            if (fd >= 0) { g_io_fd = fd; g_io_conn_ok = 0; }
        }
        if (g_io_fd < 0) {
            err = ENODEV;
        } else {
            g_io_phase = 2;
            err = step_ipc(g_io_fd, &g_io_buf);
            if (err != 0) {
                /* Drop the connection without messaging the (possibly stuck) server */
                ConnectDetach(g_io_fd);
                g_io_fd = -1;
            } else {
                g_io_conn_ok++;
            }
        }
        g_io_phase = 0;
        g_io_err = err;
        __atomic_store_n(&g_io_resp_seq, seq, __ATOMIC_RELEASE);
    }
    return NULL;
}

/* ---------------- Hang report thread ---------------- */
static sem_t g_report_req;
static volatile int32_t g_report_pid;
static volatile uint32_t g_report_count;
static volatile uint32_t g_reports_sent, g_reports_failed;

static void *report_thread(void *arg) {
    (void)arg;
    int coid = -1;
    while (g_running) {
        if (sem_wait(&g_report_req) == -1) continue;
        pg_hang_msg_t m = { PG_HANG_MSG_TYPE, 0, PG_HANG_MAGIC, g_report_pid, g_report_count };
        if (coid == -1) coid = name_open(PG_SUPERVISOR_NAME, 0);
        uint64_t to = 5000000ULL;
        TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &to, NULL);
        if (coid == -1 || MsgSend(coid, &m, sizeof(m), NULL, 0) == -1) {
            g_reports_failed++;
            slog2f(g_slog, 0, SLOG2_ERROR, "safety_ctrl: hang report failed: %s", strerror(errno));
            if (coid != -1) { name_close(coid); coid = -1; }
        } else {
            g_reports_sent++;
        }
    }
    return NULL;
}

/* ---------------- Advisory thread ---------------- */
typedef struct {
    volatile uint32_t seq;
    pg_ai_msg_t msg;
    uint64_t rx_ns;
    uint64_t accepted, rejected;
} pg_adv_slot_t;
static pg_adv_slot_t g_adv;

static void *adv_thread(void *arg) {
    name_attach_t *att = arg;
    union { struct _pulse pulse; uint16_t type; pg_ai_msg_t ai; uint8_t raw[512]; } m;
    struct _msg_info info;
    while (g_running) {
        rcvid_t rcvid = MsgReceive(att->chid, &m, sizeof(m), &info);
        if (rcvid == -1) { if (errno == EINTR) continue; break; }
        if (rcvid == 0) {
            if (m.pulse.code == _PULSE_CODE_DISCONNECT) ConnectDetach(m.pulse.scoid);
            continue;
        }
        if (m.type == _IO_CONNECT) { MsgReply(rcvid, EOK, NULL, 0); continue; }
        if (m.type != PG_AI_MSG_TYPE || (size_t)info.msglen < sizeof(pg_ai_msg_t)) {
            MsgError(rcvid, ENOSYS);
            continue;
        }
        struct _client_info ci;
        int ok = (ConnectClientInfo(info.scoid, &ci, 0) != -1) && ci.cred.euid == PG_UID_SIDECAR
                 && m.ai.magic == PG_AI_MAGIC && isfinite(m.ai.score)
                 && m.ai.score >= 0.0f && m.ai.score <= 1.0f;
        uint32_t s = pg_seq_write_begin(&g_adv.seq);
        if (ok) { g_adv.msg = m.ai; g_adv.rx_ns = pg_now_ns(); g_adv.accepted++; }
        else    { g_adv.rejected++; }
        pg_seq_write_end(&g_adv.seq, s);
        if (ok) MsgReply(rcvid, EOK, NULL, 0);
        else    MsgError(rcvid, EPERM);
    }
    return NULL;
}

/* ---------------- Event ring (rt -> telem) ---------------- */
enum { EV_STO = 1, EV_RECOVERED, EV_DERATE_ON, EV_DERATE_OFF, EV_DRIVE_WDT, EV_MISS, EV_REARM };
typedef struct { uint64_t seq; uint32_t code; int32_t a, b; float f; } pg_evt_t;
#define EVT_N 128U
static pg_evt_t g_evt[EVT_N];
static volatile uint32_t g_evt_w, g_evt_r;

static void evt_push(uint64_t seq, uint32_t code, int32_t a, int32_t b, float f) {
    uint32_t w = g_evt_w;
    if (w - __atomic_load_n(&g_evt_r, __ATOMIC_ACQUIRE) >= EVT_N) return;
    g_evt[w % EVT_N] = (pg_evt_t){ seq, code, a, b, f };
    __atomic_store_n(&g_evt_w, w + 1U, __ATOMIC_RELEASE);
}

static const char *sto_reason_name(uint32_t r) {
    switch (r) {
    case PG_STO_STARTUP: return "STARTUP";
    case PG_STO_DRIVER_CRASH: return "DRIVER_CRASH";
    case PG_STO_DRIVER_HANG: return "DRIVER_HANG";
    case PG_STO_LIMIT: return "LIMIT_BREACH";
    case PG_STO_ENCODER: return "ENCODER_PLAUSIBILITY";
    default: return "NONE";
    }
}
static const char *state_name(uint32_t st) {
    switch (st) {
    case PG_STATE_NORMAL: return "NORMAL";
    case PG_STATE_DEGRADED_ADVISORY: return "DEGRADED_AI";
    case PG_STATE_SAFE_STOP_STO: return "SAFE_STOP_STO";
    case PG_STATE_RECOVERING: return "RECOVERING";
    default: return "UNKNOWN";
    }
}

/* ---------------- Telemetry thread ---------------- */
typedef struct { const char *host; int port; } telem_cfg_t;

static void *telem_thread(void *arg) {
    telem_cfg_t *cfg = arg;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in to;
    memset(&to, 0, sizeof(to));
    to.sin_family = AF_INET;
    to.sin_port = htons((uint16_t)cfg->port);
    inet_pton(AF_INET, cfg->host, &to.sin_addr);
    const pg_sup_state_t *sup = NULL;
    unsigned n = 0;

    while (g_running) {
        usleep(20000);
        n++;
        uint32_t r = g_evt_r;
        while (r != __atomic_load_n(&g_evt_w, __ATOMIC_ACQUIRE)) {
            pg_evt_t e = g_evt[r % EVT_N];
            r++;
            __atomic_store_n(&g_evt_r, r, __ATOMIC_RELEASE);
            switch (e.code) {
            case EV_STO:
                printf("[safety_ctrl] seq=%llu STO ENGAGED reason=%s err=%d (%s) driver=%d\n",
                       (unsigned long long)e.seq, sto_reason_name((uint32_t)e.a), e.b,
                       e.b ? strerror(e.b) : "-", (int)e.f);
                break;
            case EV_RECOVERED:
                printf("[safety_ctrl] seq=%llu RECOVERED with driver PID %d in %.2f ms (bumpless)\n",
                       (unsigned long long)e.seq, e.a, e.f);
                break;
            case EV_DERATE_ON:
                printf("[safety_ctrl] seq=%llu AI ADVISORY score=%.3f -> DEGRADED_AI (derated)\n",
                       (unsigned long long)e.seq, e.f);
                break;
            case EV_DERATE_OFF:
                printf("[safety_ctrl] seq=%llu AI advisory cleared (score=%.3f for %u ms) -> NORMAL\n",
                       (unsigned long long)e.seq, e.f, PG_AI_CLEAR_HOLD_MS);
                break;
            case EV_DRIVE_WDT:
                printf("[safety_ctrl] seq=%llu drive watchdog latched (trips=%d) -> re-arming\n",
                       (unsigned long long)e.seq, e.a);
                break;
            case EV_REARM:
                printf("[safety_ctrl] seq=%llu drive re-armed (reset token %d)\n",
                       (unsigned long long)e.seq, e.a);
                break;
            case EV_MISS:
                printf("[safety_ctrl] seq=%llu DEADLINE MISS jitter=%.1f us\n",
                       (unsigned long long)e.seq, e.f);
                break;
            }
        }

        pg_ctrl_state_t st;
        if (pg_seq_read(&g_state->seq, &st, g_state, sizeof(st)) != 0) continue;
        if (!sup && (n % 50U) == 1U) sup = pg_shm_map(PG_SHM_SUP_STATE, sizeof(pg_sup_state_t), 0);

        if (fd >= 0) {
            pg_telemetry_pkt_t p;
            memset(&p, 0, sizeof(p));
            p.magic = PG_TELEM_MAGIC;
            p.version = PG_TELEM_VERSION;
            p.cycle_seq = st.cycle_seq;
            p.ts_ns = st.ts_ns;
            p.safety_state = st.safety_state;
            p.sto_active = st.sto_active;
            p.sto_reason = st.sto_reason;
            p.active_fault = st.active_fault;
            p.respawn_sensor = sup ? sup->respawn_sensor : st.driver_changes;
            p.respawn_ctrl = sup ? sup->respawn_ctrl : 0;
            p.drive_wdt_trips = st.drive_wdt_trips;
            p.drive_sto = st.drive_sto;
            p.pid_sensor = st.pid_sensor;
            p.pid_ctrl = st.pid_ctrl;
            p.pid_sidecar = st.pid_sidecar;
            p.pid_supervisor = sup ? sup->pid_supervisor : 0;
            p.angle_rad = (float)st.angle_rad;
            p.target_angle_rad = (float)st.target_angle_rad;
            p.vel_rad_s = (float)st.vel_rad_s;
            p.cmd_torque_nm = (float)st.cmd_torque_nm;
            p.measured_torque_nm = (float)st.measured_torque_nm;
            p.torque_residual_nm = (float)(st.measured_torque_nm - st.model_torque_nm);
            p.ai_anomaly_score = st.ai_score;
            p.loop_jitter_us = st.loop_jitter_us;
            p.max_jitter_us = st.max_jitter_us;
            p.exec_us = st.exec_us;
            p.max_exec_us = st.max_exec_us;
            p.last_recovery_ms = st.last_recovery_ms;
            p.last_wdt_reaction_ms = st.last_wdt_reaction_ms;
            p.ai_fresh = st.ai_fresh;
            p.ai_storm_active = st.ai_storm_active;
            p.probes_run = st.probes_run;
            p.probes_blocked = st.probes_blocked;
            p.forged_rejected = sup ? sup->forged_hang_rejected : 0;
            p.deadline_misses = (uint32_t)st.deadline_misses;
            p.ipc_timeouts = (uint32_t)st.ipc_timeouts;
            p.hang_kills = sup ? sup->hang_kills : 0;
            for (int i = 0; i < PG_JIT_BUCKETS; i++) p.jit_hist[i] = (uint32_t)st.jit_hist[i];
            (void)sendto(fd, &p, sizeof(p), MSG_DONTWAIT, (struct sockaddr *)&to, sizeof(to));
        }

        if ((n % 50U) == 0U) {
            printf("[1kHz seq=%llu] state=%-13s sto=%u drv=%d ang=%+.3f ref=%+.3f tau=%+.2fNm ai=%.2f%s "
                   "jit=%.1fus(max %.1f) exec=%.1fus(max %.1f) miss=%llu to=%llu\n",
                   (unsigned long long)st.cycle_seq, state_name(st.safety_state), st.sto_active,
                   st.pid_sensor, st.angle_rad, st.target_angle_rad, st.measured_torque_nm,
                   st.ai_score, st.ai_fresh ? "" : "(stale)", st.loop_jitter_us, st.max_jitter_us,
                   st.exec_us, st.max_exec_us, (unsigned long long)st.deadline_misses,
                   (unsigned long long)st.ipc_timeouts);
        }
        fflush(stdout);
    }
    if (fd >= 0) close(fd);
    return NULL;
}

static int spawn_thread(pthread_t *t, int prio, int explicit_sched, void *(*fn)(void *), void *arg) {
    pthread_attr_t a;
    pthread_attr_init(&a);
    if (explicit_sched) {
        struct sched_param sp = { .sched_priority = prio };
        pthread_attr_setinheritsched(&a, PTHREAD_EXPLICIT_SCHED);
        pthread_attr_setschedpolicy(&a, SCHED_FIFO);
        pthread_attr_setschedparam(&a, &sp);
    }
    int rc = pthread_create(t, &a, fn, arg);
    pthread_attr_destroy(&a);
    return rc;
}

static uint32_t jit_bucket(float us) {
    static const float edges[PG_JIT_BUCKETS - 1] = { 10, 25, 50, 100, 200, 500, 1000 };
    for (uint32_t i = 0; i < PG_JIT_BUCKETS - 1; i++) if (us < edges[i]) return i;
    return PG_JIT_BUCKETS - 1;
}

int main(int argc, char **argv) {
    telem_cfg_t tcfg = { "10.0.2.2", PG_TELEM_PORT };
    unsigned max_seconds = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--host") && i + 1 < argc) tcfg.host = argv[++i];
        else if (!strcmp(argv[i], "--port") && i + 1 < argc) tcfg.port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--duration") && i + 1 < argc) max_seconds = (unsigned)atoi(argv[++i]);
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    g_slog = pg_slog_init("pg_safety_ctrl");
    struct sched_param sp = { .sched_priority = PG_PRIO_CONTROLLER };
    sched_setscheduler(0, SCHED_FIFO, &sp);
    g_cps = (double)SYSPAGE_ENTRY(qtime)->cycles_per_sec;

    /* --- Shared objects owned by the controller, read-only for everyone else --- */
    g_sto = pg_shm_create(PG_SHM_STO_LINE, sizeof(*g_sto), 0644, PG_UID_CTRL, PG_GID_CTRL);
    g_state = pg_shm_create(PG_SHM_CTRL_STATE, sizeof(*g_state), 0644, PG_UID_CTRL, PG_GID_CTRL);
    if (!g_sto || !g_state) { perror("controller shm"); return EXIT_FAILURE; }
    g_sto->sto_request = 1;                   /* safe default until proven otherwise */
    g_sto->ctrl_pid = (int32_t)getpid();
    __atomic_thread_fence(__ATOMIC_RELEASE);
    g_sto->magic = PG_STO_MAGIC;
    {
        uint32_t s = pg_seq_write_begin(&g_state->seq);
        memset((uint8_t *)g_state + sizeof(uint32_t), 0, sizeof(*g_state) - sizeof(uint32_t));
        g_state->magic = PG_CTRL_MAGIC;
        g_state->pid_ctrl = (int32_t)getpid();
        g_state->sto_active = 1;
        g_state->safety_state = PG_STATE_SAFE_STOP_STO;
        g_state->sto_reason = PG_STO_STARTUP;
        pg_seq_write_end(&g_state->seq, s);
    }

    /* --- Private, fixed-priority timer channel: nobody else can connect --- */
    int chid = ChannelCreate(_NTO_CHF_FIXED_PRIORITY | _NTO_CHF_PRIVATE);
    int self_coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);
    if (chid == -1 || self_coid == -1) { perror("ChannelCreate"); return EXIT_FAILURE; }
    struct sigevent ev;
    SIGEV_PULSE_INIT(&ev, self_coid, PG_PRIO_CONTROLLER, PG_PULSE_TIMER_TICK, 0);
    timer_t timer_id;
    if (timer_create(CLOCK_MONOTONIC, &ev, &timer_id) == -1) { perror("timer_create"); return EXIT_FAILURE; }

    /* --- Advisory inbox --- */
    name_attach_t *adv_att = name_attach(NULL, PG_CTRL_NAME, 0);
    if (!adv_att) perror("name_attach(pulseguard_ctrl)");

    sem_init(&g_io_req, 0, 0);
    sem_init(&g_report_req, 0, 0);
    pthread_t t_io, t_adv, t_tel, t_rep;
    if (spawn_thread(&t_io, PG_PRIO_CTRL_IO, 1, io_thread, NULL) != 0) { perror("io thread"); return EXIT_FAILURE; }
    if (adv_att) spawn_thread(&t_adv, PG_PRIO_CTRL_TELEM, 1, adv_thread, adv_att);
    spawn_thread(&t_rep, PG_PRIO_CTRL_IO, 1, report_thread, NULL);
    spawn_thread(&t_tel, PG_PRIO_CTRL_TELEM, 1, telem_thread, &tcfg);


    static const pg_keep_t keep[] = { { PROCMGR_AID_TRACE, 0, 0 } };
    int denied = pg_drop_privileges(PG_UID_CTRL, PG_GID_CTRL, keep, 1);
    if (denied < 0) { fprintf(stderr, "[safety_ctrl] privilege drop failed: %s\n", strerror(errno)); return EXIT_FAILURE; }
    slog2f(g_slog, 0, SLOG2_INFO, "safety_ctrl[%d] uid=%d 1kHz prio %d, %d abilities denied+locked",
           (int)getpid(), (int)getuid(), PG_PRIO_CONTROLLER, denied);
    printf("[safety_ctrl] PID %d uid %d: 1 kHz loop prio %d, io prio %d, telemetry prio %d -> %s:%d, %d abilities locked\n",
           (int)getpid(), (int)getuid(), PG_PRIO_CONTROLLER, PG_PRIO_CTRL_IO, PG_PRIO_CTRL_TELEM,
           tcfg.host, tcfg.port, denied);
    fflush(stdout);

    /* TIMER_PRECISE: exempt this timer from QNX 8 timer tolerance/coalescing */
    struct itimerspec its = { .it_value = { 0, PG_PERIOD_NS }, .it_interval = { 0, PG_PERIOD_NS } };
    if (timer_settime(timer_id, TIMER_PRECISE, &its, NULL) == -1) {
        slog2f(g_slog, 0, SLOG2_WARNING, "safety_ctrl: TIMER_PRECISE refused (%s), using default timer", strerror(errno));
        timer_settime(timer_id, 0, &its, NULL);
    }

    /* --- Loop state --- */
    pg_ctrl_law_t law = { 0.0 };
    uint32_t state = PG_STATE_SAFE_STOP_STO, sto_reason = PG_STO_STARTUP, sto_active = 1;
    uint64_t fault_start_cyc = ClockCycles();
    const uint64_t io_budget_cyc = (uint64_t)(g_cps * (double)PG_IO_BUDGET_NS / 1e9);
    float last_recovery_ms = 0.0f;
    double angle = 0, motor_angle = 0, vel = 0, meas_tau = 0, mod_tau = 0, cmd_tau = 0;
    uint32_t active_fault = 0, last_driver_pid = 0, hung_driver_pid = 0, driver_changes = 0;
    uint32_t drive_sto = 1, drive_wdt_latched = 1, drive_wdt_trips = 0;
    uint64_t rearm_seq = 0;
    float wdt_reaction = 0, ctrl_outage = 0;
    uint64_t seq = 0, prev_cyc = 0, ipc_timeouts = 0, ipc_errors = 0, misses = 0;
    uint32_t hang_reports = 0, pending_hang_pulse = 0;
    float cur_jit = 0, max_jit = 0, exec_us = 0, max_exec = 0;
    uint64_t hist[PG_JIT_BUCKETS] = { 0 };
    int io_busy = 0, io_stuck = 0;
    uint32_t connect_stall = 0, hang_confirmed = 0, io_late = 0;
    uint64_t late_replies = 0;
    uint32_t enc_bad = 0, enc_good = 0;
    uint64_t stuck_since = 0;
    float ai_score = 0.0f;
    uint32_t ai_fresh = 0;
    uint64_t ai_low_since = 0, last_adv_rx = 0;
    pg_adv_slot_t adv;
    memset(&adv, 0, sizeof(adv));

    union { struct _pulse pulse; uint8_t raw[64]; } rb;
    while (g_running) {
        if (MsgReceivePulse(chid, &rb, sizeof(rb), NULL) == -1) {
            if (errno == EINTR) continue;
            break;
        }
        if (rb.pulse.code != PG_PULSE_TIMER_TICK) continue;

        uint64_t wake = ClockCycles();
        seq++;
        g_sto->heartbeat = seq;                  /* dead-man heartbeat first */
        TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_CYCLE_START, (unsigned)seq, state);

        if (prev_cyc) {
            cur_jit = (float)fabs(((double)(wake - prev_cyc) / g_cps) * 1e6 - 1000.0);
            if (seq > 5) {
                if (cur_jit > max_jit) max_jit = cur_jit;
                uint32_t b = jit_bucket(cur_jit);
                hist[b]++;
                if (b == PG_JIT_BUCKETS - 1) {
                    misses++;
                    TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_DEADLINE_MISS, (unsigned)seq, (unsigned)cur_jit);
                    evt_push(seq, EV_MISS, 0, 0, cur_jit);
                }
            }
        }
        prev_cyc = wake;
        uint64_t now_ns = pg_now_ns();

        /* ---- AI advisory (in-process seqlock, written by adv thread) ---- */
        if (pg_seq_read(&g_adv.seq, &adv, &g_adv, sizeof(adv)) == 0 && adv.accepted) {
            ai_fresh = (now_ns - adv.rx_ns) < (uint64_t)PG_AI_STALE_MS * 1000000ULL;
            if (adv.rx_ns != last_adv_rx) { last_adv_rx = adv.rx_ns; ai_score = adv.msg.score; }
        } else {
            ai_fresh = 0;
        }
        if (ai_fresh && state == PG_STATE_NORMAL && ai_score >= PG_AI_DERATE_ON) {
            state = PG_STATE_DEGRADED_ADVISORY;
            ai_low_since = 0;
            TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_AI_ADVISORY, (unsigned)(ai_score * 1000.0f), (unsigned)seq);
            evt_push(seq, EV_DERATE_ON, 0, 0, ai_score);
        } else if (state == PG_STATE_DEGRADED_ADVISORY) {
            if (ai_fresh && ai_score < PG_AI_DERATE_OFF) {
                if (!ai_low_since) ai_low_since = now_ns;
                if (now_ns - ai_low_since >= (uint64_t)PG_AI_CLEAR_HOLD_MS * 1000000ULL) {
                    state = PG_STATE_NORMAL;
                    evt_push(seq, EV_DERATE_OFF, 0, 0, ai_score);
                }
            } else {
                ai_low_since = 0;
            }
        }

        /* ---- Driver transaction with a hard deadline ---- */
        int have_reply = 0, io_err = 0, io_done = 0;
        if (!io_busy) {
            g_io_buf.seq = seq;
            g_io_buf.cmd_torque_nm = sto_active ? 0.0 : cmd_tau;
            __atomic_store_n(&g_io_req_seq, seq, __ATOMIC_RELEASE);
            io_busy = 1;
            sem_post(&g_io_req);
        }
        /* Bounded spin: QNX rounds blocking timeouts up to the 1 ms clock
         * tick, which is too coarse for an 800 us budget. Spinning on the
         * completion flag against ClockCycles() is exact, and only lasts
         * the full budget when the driver is already failing. */
        if (io_busy) {
            uint64_t dl = wake + io_budget_cyc;
            int checked_once = 0;
            while (io_busy && (!checked_once || (!io_stuck && ClockCycles() < dl))) {
                checked_once = 1;
                if (__atomic_load_n(&g_io_resp_seq, __ATOMIC_ACQUIRE) == g_io_req_seq) {
                    io_busy = 0;
                    io_done = 1;
                    io_err = g_io_err;
                }
            }
        }
        if (io_done) {
            int was_stuck = io_stuck;
            io_stuck = 0;
            if (io_err == 0 && !was_stuck) have_reply = 1;
            else if (io_err == ETIMEDOUT) { ipc_timeouts++; }
            else if (io_err != ENODEV && !was_stuck) { ipc_errors++; }
            if (io_err == ETIMEDOUT && !sto_active) {
                hung_driver_pid = last_driver_pid;
            }
        } else if (io_busy && !io_stuck) {
            /* Reply missed the budget. A driver that has already answered on
             * this connection is hung. A connection still being set up (open,
             * first cold transaction of a freshly started driver) is only
             * "not ready" unless it stays that way for 50 ms. */
            int warm = (g_io_phase == 2 && g_io_conn_ok > 0);
            if (warm && !io_late) {
                /* One late reply is tolerated (hold the last command for one
                 * period, like a safety-fieldbus watchdog). Two in a row is a
                 * fault: worst-case detection is 1.5 ms after the request. */
                io_late = 1;
                late_replies++;
                io_err = ENODEV;
            } else if (warm || ++connect_stall >= 50U) {
                io_stuck = 1;
                ipc_timeouts++;
                io_err = ETIMEDOUT;
                TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_IPC_TIMEOUT, (unsigned)seq, last_driver_pid);
                hung_driver_pid = last_driver_pid;
            } else {
                io_err = ENODEV;
            }
        }
        if (io_done) { connect_stall = 0; io_late = 0; }

        int fault_now = (!have_reply && io_err != 0 && io_err != ENODEV) || (io_stuck && !sto_active);
        if (fault_now && !sto_active) {
            /* Fail safe fast: torque off through the STO line this cycle */
            sto_active = 1;
            sto_reason = (io_err == ETIMEDOUT || io_stuck) ? PG_STO_DRIVER_HANG : PG_STO_DRIVER_CRASH;
            state = PG_STATE_SAFE_STOP_STO;
            g_sto->sto_request = 1;
            fault_start_cyc = wake;
            stuck_since = seq;
            hang_confirmed = 0;
            TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_STO_ENGAGED, (unsigned)seq, sto_reason);
            evt_push(seq, EV_STO, (int32_t)sto_reason, io_err, (float)last_driver_pid);
        }
        /* Escalate slow: only a driver that stays stuck for PG_HANG_CONFIRM_MS
         * is reported for a kill. A late reply (e.g. a hypervisor stall)
         * recovers with the same driver. */
        if (sto_active && sto_reason == PG_STO_DRIVER_HANG && io_stuck && !hang_confirmed &&
            seq - stuck_since >= PG_HANG_CONFIRM_MS) {
            hang_confirmed = 1;
            hang_reports++;
            pending_hang_pulse = 1;
        }

        if (have_reply) {
            pg_step_io_t r = g_io_buf;
            angle = r.angle_rad;
            motor_angle = r.motor_angle_rad;
            vel = r.vel_rad_s;
            meas_tau = r.measured_torque_nm;
            mod_tau = r.model_torque_nm;
            active_fault = r.active_fault;
            drive_sto = r.drive_sto;
            drive_wdt_latched = r.drive_wdt_latched;
            drive_wdt_trips = r.drive_wdt_trips;
            wdt_reaction = r.last_wdt_reaction_ms;
            ctrl_outage = r.last_ctrl_outage_ms;
            if (last_driver_pid && r.driver_pid != last_driver_pid) driver_changes++;
            last_driver_pid = r.driver_pid;

            double disc = fabs(angle - motor_angle);
            enc_bad = (disc > PG_ENC_PLAUS_RAD) ? enc_bad + 1U : 0U;
            enc_good = (disc < 0.5 * PG_ENC_PLAUS_RAD) ? enc_good + 1U : 0U;
            if (enc_bad >= PG_ENC_PLAUS_CYCLES && !(sto_active && sto_reason == PG_STO_LIMIT)) {
                if (sto_reason != PG_STO_ENCODER) {
                    if (!sto_active) fault_start_cyc = wake;
                    TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_STO_ENGAGED, (unsigned)seq, PG_STO_ENCODER);
                    evt_push(seq, EV_STO, PG_STO_ENCODER, 0, (float)last_driver_pid);
                }
                sto_active = 1;
                sto_reason = PG_STO_ENCODER;
                state = PG_STATE_SAFE_STOP_STO;
            } else if (fabs(angle) > PG_LIMIT_ANGLE_RAD || fabs(vel) > PG_LIMIT_VEL_RAD_S ||
                fabs(meas_tau) > PG_LIMIT_TORQUE_NM) {
                if (sto_reason != PG_STO_LIMIT) {
                    TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_STO_ENGAGED, (unsigned)seq, PG_STO_LIMIT);
                    evt_push(seq, EV_STO, PG_STO_LIMIT, 0, (float)last_driver_pid);
                    slog2f(g_slog, 0, SLOG2_CRITICAL, "safety_ctrl: envelope breach angle=%.3f vel=%.3f tau=%.2f",
                           angle, vel, meas_tau);
                }
                sto_active = 1;
                sto_reason = PG_STO_LIMIT;
                state = PG_STATE_SAFE_STOP_STO;
            } else if (!sto_active && drive_wdt_latched) {
                /* Drive tripped on its own (e.g. a stall long enough to starve the heartbeat) */
                sto_active = 1;
                sto_reason = PG_STO_STARTUP;
                state = PG_STATE_SAFE_STOP_STO;
                fault_start_cyc = wake;
                evt_push(seq, EV_DRIVE_WDT, (int32_t)drive_wdt_trips, 0, 0);
            } else if (sto_active && sto_reason != PG_STO_LIMIT) {
                int new_driver_ok = (!hang_confirmed || (r.driver_pid != hung_driver_pid)) &&
                                    (sto_reason != PG_STO_ENCODER || enc_good >= 100U);
                if (state == PG_STATE_SAFE_STOP_STO && new_driver_ok) state = PG_STATE_RECOVERING;
                if (state == PG_STATE_RECOVERING && fabs(vel) < 0.25) {
                    if (drive_wdt_latched) {
                        if (!rearm_seq || seq - rearm_seq >= 20U) {    /* retry every 20 ms */
                            g_sto->reset_token = g_sto->reset_token + 1U;
                            rearm_seq = seq;
                            evt_push(seq, EV_REARM, (int32_t)g_sto->reset_token, 0, 0);
                        }
                    } else {
                        rearm_seq = 0;
                        hang_confirmed = 0;
                        last_recovery_ms = (float)(((double)(wake - fault_start_cyc) / g_cps) * 1e3);
                        sto_active = 0;
                        sto_reason = PG_STO_NONE;
                        g_sto->sto_request = 0;
                        law.ref = angle;
                        ai_low_since = 0;
                        state = (ai_fresh && ai_score >= PG_AI_DERATE_ON) ? PG_STATE_DEGRADED_ADVISORY : PG_STATE_NORMAL;
                        TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_CTRL_RECOVERED,
                                   last_driver_pid, (unsigned)(last_recovery_ms * 1000.0f));
                        evt_push(seq, EV_RECOVERED, (int32_t)last_driver_pid, 0, last_recovery_ms);
                    }
                }
            }
        }

        /* ---- Control law for the next transaction ---- */
        int derated = (state == PG_STATE_DEGRADED_ADVISORY);
        pg_ctrl_ref_step(&law, (double)seq * 0.001, derated,
                         sto_active || state == PG_STATE_RECOVERING, angle, PG_TRAJ_AMP_RAD, PG_TRAJ_FREQ_HZ);
        cmd_tau = sto_active ? 0.0 : pg_ctrl_torque(&law, derated, angle, vel);
        g_sto->sto_request = sto_active;

        /* ---- Publish (lock-free seqlock, no syscalls) ---- */
        exec_us = (float)(((double)(ClockCycles() - wake) / g_cps) * 1e6);
        if (seq > 5 && exec_us > max_exec) max_exec = exec_us;
        uint32_t s = pg_seq_write_begin(&g_state->seq);
        g_state->cycle_seq = seq;
        g_state->ts_ns = now_ns;
        g_state->pid_ctrl = (int32_t)getpid();
        g_state->pid_sensor = (int32_t)last_driver_pid;
        g_state->safety_state = state;
        g_state->sto_active = sto_active;
        g_state->sto_reason = sto_reason;
        g_state->active_fault = active_fault;
        g_state->driver_changes = driver_changes;
        g_state->hang_reports = hang_reports;
        g_state->hung_driver_pid = hung_driver_pid;
        g_state->ai_fresh = ai_fresh;
        g_state->timer_chid = chid;
        g_state->ipc_timeouts = ipc_timeouts;
        g_state->ipc_errors = ipc_errors;
        g_state->deadline_misses = misses;
        g_state->late_replies = late_replies;
        g_state->angle_rad = angle;
        g_state->motor_angle_rad = motor_angle;
        g_state->target_angle_rad = law.ref;
        g_state->vel_rad_s = vel;
        g_state->cmd_torque_nm = cmd_tau;
        g_state->measured_torque_nm = meas_tau;
        g_state->model_torque_nm = mod_tau;
        g_state->ai_score = ai_score;
        g_state->loop_jitter_us = cur_jit;
        g_state->max_jitter_us = max_jit;
        g_state->exec_us = exec_us;
        g_state->max_exec_us = max_exec;
        g_state->last_recovery_ms = last_recovery_ms;
        g_state->drive_sto = drive_sto;
        g_state->drive_wdt_trips = drive_wdt_trips;
        g_state->last_wdt_reaction_ms = wdt_reaction;
        g_state->last_ctrl_outage_ms = ctrl_outage;
        memcpy(g_state->jit_hist, hist, sizeof(hist));
        g_state->ai_msgs_accepted = adv.accepted;
        g_state->ai_msgs_rejected = adv.rejected;
        g_state->ai_raw_score = adv.msg.raw_score;
        memcpy(g_state->ai_feats, adv.msg.feats, sizeof(g_state->ai_feats));
        g_state->ai_storm_active = adv.msg.storm_active;
        g_state->pid_sidecar = adv.msg.pid_sidecar;
        g_state->probes_run = adv.msg.probes_run;
        g_state->probes_blocked = adv.msg.probes_blocked;
        g_state->probe_rounds = adv.msg.probe_rounds;
        memcpy(g_state->probe_errno, adv.msg.probe_errno, sizeof(g_state->probe_errno));
        pg_seq_write_end(&g_state->seq, s);

        /* Hang report goes out only after the state that corroborates it is published */
        if (io_stuck && hang_confirmed && (seq % 100U) == 0U) pending_hang_pulse = 1;   /* remind */
        if (pending_hang_pulse) {
            pending_hang_pulse = 0;
            g_report_pid = (int32_t)hung_driver_pid;
            g_report_count = hang_reports;
            sem_post(&g_report_req);               /* never blocks the 1 kHz loop */
        }

        if (max_seconds && seq >= (uint64_t)max_seconds * PG_LOOP_HZ) break;
    }

    g_sto->sto_request = 1;   /* orderly shutdown: torque off */
    g_running = 0;
    timer_delete(timer_id);
    return EXIT_SUCCESS;
}
