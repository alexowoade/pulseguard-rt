#include "pulseguard_proto.h"

#include <errno.h>
#include <math.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include <sys/resmgr.h>
#include <sys/slog2.h>
#include <sys/trace.h>

#define MAX_BLOCKED_CLIENTS 8

typedef struct {
    double   angle_rad;
    double   vel_rad_s;
    double   measured_torque_nm;
    double   model_torque_nm;
    uint32_t sto_active;
    uint32_t fault_mode;
    float    fault_severity;
    uint64_t step_count;
    uint64_t fault_ticks;
} joint_plant_t;

static joint_plant_t g_plant = {0};
static rcvid_t g_blocked_rcvids[MAX_BLOCKED_CLIENTS] = {0};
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
    cfg.buffer_set_name = "pg_sensor_rm";
    cfg.num_buffers = 1;
    cfg.verbosity_level = SLOG2_INFO;
    cfg.buffer_config[0].buffer_name = "main";
    cfg.buffer_config[0].num_pages = 2;
    if (slog2_register(&cfg, &g_slog, 0) == -1) {
        g_slog = NULL;
    }
}

static void park_blocked_rcvid(rcvid_t rcvid) {
    for (int i = 0; i < MAX_BLOCKED_CLIENTS; i++) {
        if (g_blocked_rcvids[i] == 0) {
            g_blocked_rcvids[i] = rcvid;
            return;
        }
    }
}

static void release_all_blocked(int err_code) {
    for (int i = 0; i < MAX_BLOCKED_CLIENTS; i++) {
        if (g_blocked_rcvids[i] != 0) {
            MsgError(g_blocked_rcvids[i], err_code);
            g_blocked_rcvids[i] = 0;
        }
    }
}

/* 1 kHz rigid-body surgical/cobotic joint dynamics (ISO/TS 15066) */
static void plant_step(const pg_step_io_t *in, pg_step_io_t *out) {
    const double dt = PG_DT_SEC;
    double cmd_tau = in->sto_active ? 0.0 : in->cmd_torque_nm;
    double grav_tau = PG_JOINT_GRAV_NM * sin(g_plant.angle_rad);
    double damp_tau = PG_JOINT_DAMPING * g_plant.vel_rad_s;

    /* Progressive physical fault injection */
    double extra_friction_tau = 0.0;
    double encoder_bias_rad = 0.0;
    if (g_plant.fault_mode == PG_FAULT_BEARING_WEAR) {
        g_plant.fault_ticks++;
        double ramp = (double)g_plant.fault_ticks / 1500.0;
        if (ramp > 1.0) ramp = 1.0;
        double sev = (g_plant.fault_severity > 0.0f) ? (double)g_plant.fault_severity : 1.0;
        double dir = (g_plant.vel_rad_s >= 0.0) ? 1.0 : -1.0;
        extra_friction_tau = dir * (2.5 + 7.5 * ramp * sev);
    } else if (g_plant.fault_mode == PG_FAULT_ENCODER_DRIFT) {
        g_plant.fault_ticks++;
        double ramp = (double)g_plant.fault_ticks / 1200.0;
        if (ramp > 1.0) ramp = 1.0;
        double sev = (g_plant.fault_severity > 0.0f) ? (double)g_plant.fault_severity : 1.0;
        encoder_bias_rad = 0.35 * ramp * sev;
        /* PMSM FOC commutation angle error creates measurable torque-model residual */
        extra_friction_tau = 4.8 * ramp * sev;
    }

    double net_tau;
    if (in->sto_active) {
        /* Fail-safe spring brake clamp drives angular velocity to zero */
        double brake = 0.0;
        if (fabs(g_plant.vel_rad_s) > 1e-4) {
            brake = (g_plant.vel_rad_s > 0.0 ? -PG_BRAKE_TORQUE_NM : PG_BRAKE_TORQUE_NM);
        }
        net_tau = brake - damp_tau - grav_tau;
        double next_vel = g_plant.vel_rad_s + (net_tau / PG_JOINT_INERTIA) * dt;
        if ((g_plant.vel_rad_s > 0.0 && next_vel < 0.0) ||
            (g_plant.vel_rad_s < 0.0 && next_vel > 0.0)) {
            next_vel = 0.0;
        }
        g_plant.vel_rad_s = next_vel;
    } else {
        net_tau = cmd_tau - damp_tau - grav_tau - extra_friction_tau;
        double accel = net_tau / PG_JOINT_INERTIA;
        g_plant.vel_rad_s += accel * dt;
    }

    g_plant.angle_rad += g_plant.vel_rad_s * dt;

    /* Mechanical end-stops at +-1.75 rad */
    if (g_plant.angle_rad > 1.75) {
        g_plant.angle_rad = 1.75;
        g_plant.vel_rad_s = 0.0;
    } else if (g_plant.angle_rad < -1.75) {
        g_plant.angle_rad = -1.75;
        g_plant.vel_rad_s = 0.0;
    }

    /* Nominal vs. measured torque (residuals expose bearing wear before 15 Nm) */
    g_plant.model_torque_nm = cmd_tau;
    g_plant.measured_torque_nm = in->sto_active ? 0.0 : (cmd_tau + extra_friction_tau);
    g_plant.sto_active = in->sto_active;
    g_plant.step_count++;

    *out = *in;
    out->timestamp_ns       = now_mono_ns();
    out->angle_rad          = g_plant.angle_rad + encoder_bias_rad;
    out->vel_rad_s          = g_plant.vel_rad_s;
    out->measured_torque_nm = g_plant.measured_torque_nm;
    out->model_torque_nm    = g_plant.model_torque_nm;
    out->active_fault       = g_plant.fault_mode;
    out->driver_pid         = (uint32_t)getpid();
}

/* Support `cat /dev/pulseguard/sensor` directly from QNX shell */
static int io_read(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_read_verify(ctp, msg, ocb, NULL);
    if (status != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }

    char buf[256];
    int len = snprintf(buf, sizeof(buf),
        "pid=%d steps=%llu angle=%.4f rad vel=%.4f rad/s tau_meas=%.3f Nm tau_mod=%.3f Nm sto=%u fault=%u\n",
        (int)getpid(),
        (unsigned long long)g_plant.step_count,
        g_plant.angle_rad,
        g_plant.vel_rad_s,
        g_plant.measured_torque_nm,
        g_plant.model_torque_nm,
        g_plant.sto_active,
        g_plant.fault_mode);

    if (ocb->offset >= len) {
        _IO_SET_READ_NBYTES(ctp, 0);
        return _RESMGR_NPARTS(0);
    }

    size_t avail = (size_t)(len - ocb->offset);
    size_t nbytes = (msg->i.nbytes < avail) ? msg->i.nbytes : avail;
    MsgReply(ctp->rcvid, (long)nbytes, buf + ocb->offset, nbytes);
    ocb->offset += (off_t)nbytes;
    return _RESMGR_NOREPLY;
}

static int io_devctl(resmgr_context_t *ctp, io_devctl_t *msg, RESMGR_OCB_T *ocb) {
    int sts = iofunc_devctl_default(ctp, msg, ocb);
    if (sts != _RESMGR_DEFAULT) {
        return sts;
    }

    switch (msg->i.dcmd) {
    case PG_DCMD_STEP_AND_READ: {
        if (msg->i.nbytes < sizeof(pg_step_io_t)) {
            return EINVAL;
        }
        /* Simulated driver hang: withhold reply so safety_ctrl TimerTimeout fires */
        if (g_plant.fault_mode == PG_FAULT_HANG) {
            park_blocked_rcvid(ctp->rcvid);
            return _RESMGR_NOREPLY;
        }

        pg_step_io_t req;
        pg_step_io_t resp;
        memcpy(&req, _DEVCTL_DATA(msg->i), sizeof(req));
        plant_step(&req, &resp);

        memset(&msg->o, 0, sizeof(msg->o));
        msg->o.ret_val = 0;
        msg->o.nbytes = sizeof(resp);
        memcpy(_DEVCTL_DATA(msg->o), &resp, sizeof(resp));
        return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o) + sizeof(resp));
    }

    case PG_DCMD_INJECT_FAULT: {
        if (msg->i.nbytes < sizeof(pg_fault_cmd_t)) {
            return EINVAL;
        }
        pg_fault_cmd_t cmd;
        memcpy(&cmd, _DEVCTL_DATA(msg->i), sizeof(cmd));

        g_plant.fault_mode = cmd.fault_mode;
        g_plant.fault_severity = cmd.severity;
        g_plant.fault_ticks = 0;

        if (cmd.fault_mode != PG_FAULT_HANG) {
            release_all_blocked(ETIMEDOUT);
        }

        slog2f(g_slog, 0, SLOG2_WARNING,
               "sensor_rm[%d] fault_mode=%u severity=%.2f",
               (int)getpid(), cmd.fault_mode, cmd.severity);
        TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_IPC_COMPLETE,
                   cmd.fault_mode, (unsigned)getpid());

        memset(&msg->o, 0, sizeof(msg->o));
        msg->o.ret_val = 0;
        msg->o.nbytes = 0;
        return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o));
    }

    default:
        return ENOSYS;
    }
}

/* Kernel invokes io_unblock when safety_ctrl's TimerTimeout expires on a hung reply */
static int io_unblock(resmgr_context_t *ctp, io_pulse_t *msg, RESMGR_OCB_T *ocb) {
    for (int i = 0; i < MAX_BLOCKED_CLIENTS; i++) {
        if (g_blocked_rcvids[i] == ctp->rcvid) {
            g_blocked_rcvids[i] = 0;
            slog2f(g_slog, 0, SLOG2_WARNING,
                   "sensor_rm[%d] io_unblock released timed-out client rcvid=%lld",
                   (int)getpid(), (long long)ctp->rcvid);
            TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_IPC_TIMEOUT,
                       (unsigned)getpid(), 1U);
            /* -1 tells kernel to return ETIMEDOUT / EINTR to the unblocking client */
            MsgError(ctp->rcvid, ETIMEDOUT);
            return _RESMGR_NOREPLY;
        }
    }
    return iofunc_unblock_default(ctp, msg, ocb);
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
           "sensor_rm[%d] procmgr_ability lock rc=%d", (int)getpid(), rc);
}

int main(void) {
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    init_slog2();

    /* Run at SCHED_FIFO 50 (inherits prio 60 from safety_ctrl during IPC) */
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = PG_PRIO_SENSOR_RM;
    sched_setscheduler(0, SCHED_FIFO, &sp);

    dispatch_t *dpp = dispatch_create();
    if (!dpp) {
        perror("dispatch_create");
        return EXIT_FAILURE;
    }

    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max = 2;
    rattr.msg_max_size = 2048;

    resmgr_connect_funcs_t connect_funcs;
    resmgr_io_funcs_t io_funcs;
    iofunc_attr_t attr;

    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs,
                     _RESMGR_IO_NFUNCS, &io_funcs);
    io_funcs.read    = io_read;
    io_funcs.devctl  = io_devctl;
    io_funcs.unblock = io_unblock;

    iofunc_attr_init(&attr, S_IFCHR | 0666, 0, 0);

    int id = resmgr_attach(dpp, &rattr, PG_SENSOR_PATH, _FTYPE_ANY, 0,
                           &connect_funcs, &io_funcs, &attr);
    if (id == -1) {
        perror("resmgr_attach");
        return EXIT_FAILURE;
    }

    /* Lock down process abilities after attaching /dev/pulseguard/sensor */
    drop_privileges();

    slog2f(g_slog, 0, SLOG2_INFO,
           "sensor_rm[%d] attached %s at SCHED_FIFO prio %d",
           (int)getpid(), PG_SENSOR_PATH, PG_PRIO_SENSOR_RM);
    printf("[sensor_rm] PID %d serving %s (SCHED_FIFO prio %d)\n",
           (int)getpid(), PG_SENSOR_PATH, PG_PRIO_SENSOR_RM);
    fflush(stdout);

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    if (!ctp) {
        perror("dispatch_context_alloc");
        return EXIT_FAILURE;
    }

    while (g_running) {
        if ((ctp = dispatch_block(ctp)) == NULL) {
            if (errno == EINTR) continue;
            perror("dispatch_block");
            break;
        }
        dispatch_handler(ctp);
    }

    release_all_blocked(ECONNRESET);
    resmgr_detach(dpp, id, _RESMGR_DETACH_ALL);
    dispatch_context_free(ctp);
    return EXIT_SUCCESS;
}
