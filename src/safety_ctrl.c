#include "pulseguard_proto.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <netinet/in.h>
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
#include <sys/socket.h>
#include <sys/syspage.h>
#include <sys/trace.h>
#include <time.h>
#include <unistd.h>

#define IPC_TIMEOUT_NS        800000ULL  /* 800 us < 1000 us cycle budget */
#define RECONNECT_INTERVAL_MS 5U         /* Check every 5 ms for fast recovery */
#define REF_SLEW_RAD_PER_TICK 0.0012     /* Max 1.2 rad/s bumpless reference slew */

static slog2_buffer_t g_slog = NULL;
static volatile sig_atomic_t g_running = 1;

static void on_signal(int sig) {
    (void)sig;
    g_running = 0;
}

static uint64_t now_mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void init_slog2(void) {
    slog2_buffer_set_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.buffer_set_name = "pg_safety_ctrl";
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
        PROCMGR_AID_EOL);
    slog2f(g_slog, 0, SLOG2_INFO,
           "safety_ctrl[%d] procmgr_ability lock rc=%d", (int)getpid(), rc);
}

static pg_shared_state_t *open_shared_state(void) {
    int fd = shm_open(PG_SHM_NAME, O_CREAT | O_RDWR, 0666);
    if (fd == -1) {
        perror("shm_open");
        return NULL;
    }
    if (ftruncate(fd, (off_t)sizeof(pg_shared_state_t)) == -1) {
        perror("ftruncate");
        close(fd);
        return NULL;
    }
    void *ptr = mmap(NULL, sizeof(pg_shared_state_t),
                     PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (ptr == MAP_FAILED) {
        perror("mmap");
        return NULL;
    }
    return (pg_shared_state_t *)ptr;
}

static int send_step_ipc(int sensor_fd, pg_step_io_t *io) {
    io_devctl_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.i.type        = _IO_DEVCTL;
    hdr.i.combine_len = sizeof(hdr.i);
    hdr.i.dcmd        = PG_DCMD_STEP_AND_READ;
    hdr.i.nbytes      = sizeof(pg_step_io_t);
    hdr.i.zero        = 0;

    iov_t siov[2];
    iov_t riov[2];
    SETIOV(&siov[0], &hdr.i, sizeof(hdr.i));
    SETIOV(&siov[1], io, sizeof(*io));
    SETIOV(&riov[0], &hdr.o, sizeof(hdr.o));
    SETIOV(&riov[1], io, sizeof(*io));

    uint64_t timeout_ns = IPC_TIMEOUT_NS;
    if (TimerTimeout(CLOCK_MONOTONIC,
                     _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY,
                     NULL, &timeout_ns, NULL) == -1) {
        return -1;
    }

    long rc = MsgSendv(sensor_fd, siov, 2, riov, 2);
    if (rc == -1) return -1;
    if (hdr.o.ret_val != 0) {
        errno = hdr.o.ret_val;
        return -1;
    }
    return 0;
}

static const char *state_name(pg_safety_state_t st) {
    switch (st) {
    case PG_STATE_NORMAL:            return "NORMAL";
    case PG_STATE_DEGRADED_ADVISORY: return "DEGRADED_AI";
    case PG_STATE_SAFE_STOP_STO:     return "SAFE_STOP_STO";
    case PG_STATE_RECOVERING:        return "RECOVERING";
    default:                         return "UNKNOWN";
    }
}

int main(int argc, char **argv) {
    const char *telem_host = "10.0.2.2";
    int telem_port = PG_TELEM_PORT;
    unsigned max_seconds = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--host") == 0 && i + 1 < argc) {
            telem_host = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            telem_port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--duration") == 0 && i + 1 < argc) {
            max_seconds = (unsigned)atoi(argv[++i]);
        }
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    init_slog2();

    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = PG_PRIO_CONTROLLER;
    sched_setscheduler(0, SCHED_FIFO, &sp);

    pg_shared_state_t *shm = open_shared_state();
    if (shm) {
        shm->pid_ctrl = (int32_t)getpid();
    }

    name_attach_t *attach = name_attach(NULL, PG_CTRL_NAME, 0);
    int chid = attach ? attach->chid : ChannelCreate(_NTO_CHF_FIXED_PRIORITY);
    if (chid == -1) {
        perror("ChannelCreate");
        return EXIT_FAILURE;
    }

    int self_coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);
    if (self_coid == -1) {
        perror("ConnectAttach");
        return EXIT_FAILURE;
    }

    struct sigevent ev;
    SIGEV_PULSE_INIT(&ev, self_coid, PG_PRIO_CONTROLLER, PG_PULSE_TIMER_TICK, 0);
    timer_t timer_id;
    if (timer_create(CLOCK_MONOTONIC, &ev, &timer_id) == -1) {
        perror("timer_create");
        return EXIT_FAILURE;
    }

    struct itimerspec its;
    its.it_value.tv_sec     = 0;
    its.it_value.tv_nsec    = 1000000L;
    its.it_interval.tv_sec  = 0;
    its.it_interval.tv_nsec = 1000000L;
    if (timer_settime(timer_id, 0, &its, NULL) == -1) {
        perror("timer_settime");
        return EXIT_FAILURE;
    }

    int udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in telem_addr;
    memset(&telem_addr, 0, sizeof(telem_addr));
    telem_addr.sin_family = AF_INET;
    telem_addr.sin_port = htons((uint16_t)telem_port);
    inet_pton(AF_INET, telem_host, &telem_addr.sin_addr);

    /* Non-blocking pulse channel to supervisor (opened lazily if supervisor starts later) */
    int sup_coid = name_open(PG_SUPERVISOR_NAME, 0);

    drop_privileges();

    const double cps = (double)SYSPAGE_ENTRY(qtime)->cycles_per_sec;
    int sensor_fd = open(PG_SENSOR_PATH, O_RDWR);
    uint32_t last_driver_pid = 0;
    uint32_t respawn_count = 0;

    pg_safety_state_t state = (sensor_fd >= 0) ? PG_STATE_NORMAL : PG_STATE_SAFE_STOP_STO;
    uint32_t sto_active = (sensor_fd >= 0) ? 0U : 1U;
    uint64_t fault_start_cycles = (sensor_fd >= 0) ? 0ULL : ClockCycles();
    float last_recovery_ms = 0.0f;

    double angle = 0.0, vel = 0.0, meas_tau = 0.0, mod_tau = 0.0;
    double cmd_tau = 0.0;
    double ref_angle = 0.0; /* Slew-rate-limited reference for bumpless transfer */
    uint32_t active_fault = PG_FAULT_NONE;
    float ai_score = 0.0f;

    uint64_t seq = 0;
    uint64_t prev_tick_cycles = 0;
    float max_jitter_us = 0.0f;
    float cur_jitter_us = 0.0f;
    uint64_t ipc_timeouts = 0;
    uint64_t ipc_errors = 0;

    slog2f(g_slog, 0, SLOG2_INFO,
           "safety_ctrl[%d] started 1kHz SCHED_FIFO prio %d cps=%.0f",
           (int)getpid(), PG_PRIO_CONTROLLER, cps);
    printf("[safety_ctrl] PID %d running 1 kHz loop (SCHED_FIFO prio %d, telem -> %s:%d)\n",
           (int)getpid(), PG_PRIO_CONTROLLER, telem_host, telem_port);
    fflush(stdout);

    union {
        struct _pulse pulse;
        uint8_t raw[64];
    } rbuf;
    iov_t rcv_iov;
    SETIOV(&rcv_iov, &rbuf, sizeof(rbuf));

    while (g_running) {
        rcvid_t rcvid = MsgReceivev(chid, &rcv_iov, 1, NULL);
        if (rcvid == -1) {
            if (errno == EINTR) continue;
            perror("MsgReceivev");
            break;
        }
        if (rcvid != 0) {
            MsgError(rcvid, ENOSYS);
            continue;
        }

        if (rbuf.pulse.code == PG_PULSE_AI_ADVISORY) {
            ai_score = (float)rbuf.pulse.value.sival_int / 1000.0f;
            if (ai_score > 1.0f) ai_score = 1.0f;
            if (ai_score >= 0.70f && state == PG_STATE_NORMAL) {
                state = PG_STATE_DEGRADED_ADVISORY;
                TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_AI_ADVISORY,
                           (unsigned)(ai_score * 1000.0f), (unsigned)seq);
                slog2f(g_slog, 0, SLOG2_WARNING,
                       "safety_ctrl[%d] AI advisory score=%.3f -> protective derating",
                       (int)getpid(), ai_score);
                printf("[safety_ctrl] AI ADVISORY score=%.3f -> DEGRADED_AI (torque/speed derated)\n",
                       ai_score);
                fflush(stdout);
            } else if (ai_score < 0.35f && state == PG_STATE_DEGRADED_ADVISORY) {
                state = PG_STATE_NORMAL;
                slog2f(g_slog, 0, SLOG2_INFO,
                       "safety_ctrl[%d] AI advisory cleared (score=%.3f) -> NORMAL",
                       (int)getpid(), ai_score);
            }
            continue;
        }

        if (rbuf.pulse.code != PG_PULSE_TIMER_TICK) {
            continue;
        }

        uint64_t now_cyc = ClockCycles();
        if (prev_tick_cycles != 0) {
            double period_us = ((double)(now_cyc - prev_tick_cycles) / cps) * 1e6;
            cur_jitter_us = (float)fabs(period_us - 1000.0);
            if (seq > 5 && cur_jitter_us > max_jitter_us) {
                max_jitter_us = cur_jitter_us;
            }
        }
        prev_tick_cycles = now_cyc;
        seq++;

        TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_CYCLE_START,
                   (unsigned)seq, (unsigned)state);

        /* Smooth surgical trajectory with slew-limited bumpless reference */
        double t_sec = (double)seq * PG_DT_SEC;
        double amp = (state == PG_STATE_DEGRADED_ADVISORY) ? 0.30 : 0.65;
        double desired_angle = amp * sin(2.0 * 3.141592653589793 * 0.25 * t_sec);
        if (sto_active || state == PG_STATE_RECOVERING) {
            ref_angle = angle; /* Track actual joint position while stopped/recovering */
        } else {
            double diff = desired_angle - ref_angle;
            if (diff > REF_SLEW_RAD_PER_TICK)       diff = REF_SLEW_RAD_PER_TICK;
            else if (diff < -REF_SLEW_RAD_PER_TICK) diff = -REF_SLEW_RAD_PER_TICK;
            ref_angle += diff;
        }

        if (sensor_fd < 0 && (seq % RECONNECT_INTERVAL_MS) == 0) {
            sensor_fd = open(PG_SENSOR_PATH, O_RDWR);
            if (sensor_fd >= 0) {
                state = PG_STATE_RECOVERING;
                slog2f(g_slog, 0, SLOG2_INFO,
                       "safety_ctrl[%d] re-opened %s after fault",
                       (int)getpid(), PG_SENSOR_PATH);
            }
        }

        if (sto_active || sensor_fd < 0) {
            cmd_tau = 0.0;
        } else {
            /* Critically damped PD + gravity compensation */
            double kp = (state == PG_STATE_DEGRADED_ADVISORY) ? 7.0 : 12.0;
            double kd = 2.6;
            double max_cmd = (state == PG_STATE_DEGRADED_ADVISORY) ? 6.5 : 13.5;
            cmd_tau = kp * (ref_angle - angle) - kd * vel + PG_JOINT_GRAV_NM * sin(angle);
            if (cmd_tau > max_cmd)  cmd_tau = max_cmd;
            if (cmd_tau < -max_cmd) cmd_tau = -max_cmd;
        }

        if (sensor_fd >= 0) {
            pg_step_io_t io;
            memset(&io, 0, sizeof(io));
            io.seq           = seq;
            io.cmd_torque_nm = cmd_tau;
            io.sto_active    = sto_active;

            if (send_step_ipc(sensor_fd, &io) == -1) {
                int err = errno;
                if (err == ETIMEDOUT) {
                    ipc_timeouts++;
                    TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_IPC_TIMEOUT,
                               (unsigned)seq, (unsigned)err);
                    /* Notify Supervisor via non-blocking pulse to kill & respawn hung driver */
                    if (sup_coid == -1) {
                        sup_coid = name_open(PG_SUPERVISOR_NAME, 0);
                    }
                    if (sup_coid != -1) {
                        MsgSendPulse(sup_coid, PG_PRIO_SUPERVISOR,
                                     PG_PULSE_DRIVER_HUNG, (int)last_driver_pid);
                    }
                } else {
                    ipc_errors++;
                }

                if (!sto_active) {
                    fault_start_cycles = now_cyc;
                    TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_STO_ENGAGED,
                               (unsigned)seq, (unsigned)err);
                    slog2f(g_slog, 0, SLOG2_CRITICAL,
                           "safety_ctrl[%d] STO+BRAKE engaged on IPC err=%d (%s) at seq=%llu",
                           (int)getpid(), err, strerror(err), (unsigned long long)seq);
                    printf("[safety_ctrl] FAULT seq=%llu err=%d (%s) -> STO + BRAKE ENGAGED\n",
                           (unsigned long long)seq, err, strerror(err));
                    fflush(stdout);
                }
                sto_active = 1;
                state = PG_STATE_SAFE_STOP_STO;
                close(sensor_fd);
                sensor_fd = -1;
            } else {
                angle        = io.angle_rad;
                vel          = io.vel_rad_s;
                meas_tau     = io.measured_torque_nm;
                mod_tau      = io.model_torque_nm;
                active_fault = io.active_fault;

                if (last_driver_pid != 0 && io.driver_pid != last_driver_pid) {
                    respawn_count++;
                }
                last_driver_pid = io.driver_pid;

                if (fabs(angle) > PG_LIMIT_ANGLE_RAD ||
                    fabs(vel) > PG_LIMIT_VEL_RAD_S ||
                    fabs(meas_tau) > PG_LIMIT_TORQUE_NM) {
                    if (!sto_active) {
                        fault_start_cycles = now_cyc;
                        TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_STO_ENGAGED,
                                   (unsigned)seq, 999U);
                        slog2f(g_slog, 0, SLOG2_CRITICAL,
                               "safety_ctrl[%d] ISO/TS 15066 LIMIT BREACH angle=%.3f vel=%.3f tau=%.2f -> STO",
                               (int)getpid(), angle, vel, meas_tau);
                        printf("[safety_ctrl] ISO/TS 15066 LIMIT BREACH angle=%.3f vel=%.3f tau=%.2f -> STO\n",
                               angle, vel, meas_tau);
                        fflush(stdout);
                    }
                    sto_active = 1;
                    state = PG_STATE_SAFE_STOP_STO;
                } else if (state == PG_STATE_RECOVERING && fabs(vel) < 0.25) {
                    if (fault_start_cycles != 0) {
                        last_recovery_ms = (float)(((double)(now_cyc - fault_start_cycles) / cps) * 1e3);
                        fault_start_cycles = 0;
                    }
                    ref_angle = angle; /* Bumpless transfer anchor */
                    sto_active = 0;
                    state = (ai_score >= 0.70f) ? PG_STATE_DEGRADED_ADVISORY : PG_STATE_NORMAL;
                    TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_DRIVER_RESPAWN,
                               io.driver_pid, (unsigned)(last_recovery_ms * 10.0f));
                    slog2f(g_slog, 0, SLOG2_INFO,
                           "safety_ctrl[%d] RECOVERED with sensor_rm[%u] in %.2f ms (bumpless)",
                           (int)getpid(), io.driver_pid, last_recovery_ms);
                    printf("[safety_ctrl] RECOVERED sensor_rm PID=%u in %.2f ms (respawns=%u)\n",
                           io.driver_pid, last_recovery_ms, respawn_count);
                    fflush(stdout);
                }
            }
        }

        /* Lock-free seqlock write to shared memory (zero blocking, zero syscalls) */
        if (shm) {
            shm->seq_lock++;
            __sync_synchronize();
            shm->cycle_seq          = seq;
            shm->ts_ns              = now_mono_ns();
            shm->pid_sensor         = (int32_t)last_driver_pid;
            shm->pid_ctrl           = (int32_t)getpid();
            shm->safety_state       = (uint32_t)state;
            shm->sto_active         = sto_active;
            shm->active_fault       = active_fault;
            shm->respawn_count      = respawn_count;
            shm->ipc_timeouts       = ipc_timeouts;
            shm->ipc_errors         = ipc_errors;
            shm->angle_rad          = angle;
            shm->target_angle_rad   = ref_angle;
            shm->vel_rad_s          = vel;
            shm->cmd_torque_nm      = cmd_tau;
            shm->measured_torque_nm = meas_tau;
            shm->model_torque_nm    = mod_tau;
            shm->ai_anomaly_score   = ai_score;
            shm->loop_jitter_us     = cur_jitter_us;
            shm->max_jitter_us      = max_jitter_us;
            shm->last_recovery_ms   = last_recovery_ms;
            __sync_synchronize();
            shm->seq_lock++;
        }

        /* 50 Hz non-blocking UDP telemetry to Host Operator Cockpit */
        if (udp_fd >= 0 && (seq % 20U) == 0) {
            pg_telemetry_pkt_t pkt;
            memset(&pkt, 0, sizeof(pkt));
            pkt.magic              = PG_TELEM_MAGIC;
            pkt.version            = 1;
            pkt.cycle_seq          = seq;
            pkt.ts_ns              = now_mono_ns();
            pkt.safety_state       = (uint32_t)state;
            pkt.sto_active         = sto_active;
            pkt.active_fault       = active_fault;
            pkt.respawn_count      = respawn_count;
            pkt.pid_sensor         = (int32_t)last_driver_pid;
            pkt.pid_ctrl           = (int32_t)getpid();
            pkt.pid_sidecar        = shm ? shm->pid_sidecar : 0;
            pkt.pid_supervisor     = shm ? shm->pid_supervisor : 0;
            pkt.angle_rad          = (float)angle;
            pkt.target_angle_rad   = (float)ref_angle;
            pkt.vel_rad_s          = (float)vel;
            pkt.cmd_torque_nm      = (float)cmd_tau;
            pkt.measured_torque_nm = (float)meas_tau;
            pkt.torque_residual_nm = (float)(meas_tau - mod_tau);
            pkt.ai_anomaly_score   = ai_score;
            pkt.loop_jitter_us     = cur_jitter_us;
            pkt.max_jitter_us      = max_jitter_us;
            pkt.last_recovery_ms   = last_recovery_ms;
            pkt.exploit_blocked = shm ? shm->exploit_blocked : 0U;
            pkt.ai_storm_active = shm ? shm->ai_storm_active : 0U;

            (void)sendto(udp_fd, &pkt, sizeof(pkt), MSG_DONTWAIT,
                         (struct sockaddr *)&telem_addr, sizeof(telem_addr));
        }

        if ((seq % 1000U) == 0) {
            printf("[1kHz seq=%llu] state=%-11s sto=%u drv=%u ang=%+.3f tgt=%+.3f tau=%+.2fNm ai=%.2f jit=%.1fus(max %.1fus) to=%llu\n",
                   (unsigned long long)seq,
                   state_name(state),
                   sto_active,
                   last_driver_pid,
                   angle,
                   ref_angle,
                   meas_tau,
                   ai_score,
                   cur_jitter_us,
                   max_jitter_us,
                   (unsigned long long)ipc_timeouts);
            fflush(stdout);
        }

        if (max_seconds > 0 && seq >= (uint64_t)max_seconds * PG_LOOP_HZ) {
            break;
        }
    }

    if (sup_coid != -1) name_close(sup_coid);
    if (sensor_fd >= 0) close(sensor_fd);
    if (udp_fd >= 0) close(udp_fd);
    timer_delete(timer_id);
    ConnectDetach(self_coid);
    if (attach) name_detach(attach, 0);
    else ChannelDestroy(chid);
    if (shm) munmap(shm, sizeof(*shm));
    return EXIT_SUCCESS;
}
