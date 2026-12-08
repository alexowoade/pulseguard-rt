/*
 * sensor_rm — resource manager for /dev/pulseguard/sensor (the joint driver).
 *
 * Talks to the simulated drive through its registers (/pg_hw_regs), the way
 * a real driver talks to MMIO. Only safety_ctrl may command the actuator:
 *   - the device node is 0600 owned by the controller's uid
 *   - io_open() checks the client's credentials and refuses everyone else
 *     (root is allowed to open it for fault injection and `cat`, but only
 *     the controller's open can issue PG_DCMD_STEP_AND_READ)
 *
 * Fault modes for testing the controller's isolation:
 *   PG_FAULT_HANG  the handler blocks without replying (deadlock). It does
 *                  not service io_unblock either, so the client's
 *                  TimerTimeout alone cannot free it.
 *   PG_FAULT_SPIN  the handler busy-loops at the client's inherited
 *                  priority (runaway driver).
 * Both are bounded by a 5 s safety net so a broken test can't wedge the VM.
 */
struct pg_ocb;
#define IOFUNC_OCB_T struct pg_ocb
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/resmgr.h>

#include "pg_common.h"

#include <sched.h>
#include <semaphore.h>
#include <signal.h>
#include <sys/neutrino.h>
#include <sys/trace.h>

typedef struct pg_ocb {
    iofunc_ocb_t hdr;
    int is_ctrl;
    int is_root;
} pg_ocb_t;

static pg_hw_regs_t *g_regs;
static slog2_buffer_t g_slog;
static volatile uint32_t g_fault_mode = PG_FAULT_NONE;
static int g_open_is_ctrl, g_open_is_root;
static uint32_t g_denied_opens;
static uint64_t g_steps;
static sem_t g_never;

static IOFUNC_OCB_T *pg_ocb_calloc(resmgr_context_t *ctp, IOFUNC_ATTR_T *attr) {
    (void)ctp; (void)attr;
    pg_ocb_t *o = calloc(1, sizeof(*o));
    if (o) { o->is_ctrl = g_open_is_ctrl; o->is_root = g_open_is_root; }
    return o;
}
static void pg_ocb_free(IOFUNC_OCB_T *o) { free(o); }

static int io_open(resmgr_context_t *ctp, io_open_t *msg, RESMGR_HANDLE_T *handle, void *extra) {
    struct _client_info *info = NULL;
    if (iofunc_client_info_ext(ctp, 0, &info, IOFUNC_CLIENTINFO_GETGROUPS) != EOK || !info) {
        return EPERM;
    }
    uid_t euid = info->cred.euid;
    pid_t pid = info->pid;
    iofunc_client_info_ext_free(&info);

    g_open_is_ctrl = (euid == PG_UID_CTRL);
    g_open_is_root = (euid == 0);
    if (!g_open_is_ctrl && !g_open_is_root) {
        g_denied_opens++;
        slog2f(g_slog, 0, SLOG2_WARNING,
               "sensor_rm[%d] REFUSED open from pid %d uid %d (only safety_ctrl may command the joint)",
               (int)getpid(), (int)pid, (int)euid);
        return EACCES;
    }
    return iofunc_open_default(ctp, msg, handle, extra);
}

static void fill_reply(pg_step_io_t *io) {
    pg_hw_regs_t snap;
    if (pg_seq_read(&g_regs->seq, &snap, g_regs, sizeof(snap)) != 0) snap = *g_regs;
    io->hw_tick              = snap.hw_tick;
    io->angle_rad            = snap.angle_enc_rad;
    io->motor_angle_rad      = snap.angle_motor_rad;
    io->vel_rad_s            = snap.vel_rad_s;
    io->measured_torque_nm   = snap.motor_torque_nm;
    io->model_torque_nm      = snap.model_torque_nm;
    io->drive_sto            = snap.sto_engaged;
    io->drive_wdt_latched    = snap.wdt_latched;
    io->drive_wdt_trips      = snap.wdt_trips;
    io->active_fault         = (g_fault_mode != PG_FAULT_NONE) ? g_fault_mode : snap.fault_mode;
    io->driver_pid           = (uint32_t)getpid();
    io->last_wdt_reaction_ms = snap.last_wdt_reaction_ms;
    io->last_ctrl_outage_ms  = snap.last_ctrl_outage_ms;
}

static void simulate_stuck_handler(uint32_t mode) {
    TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, PG_TRACE_DRIVER_STUCK, mode, (unsigned)getpid());
    slog2f(g_slog, 0, SLOG2_CRITICAL, "sensor_rm[%d] handler %s (no reply, unblock not serviced)",
           (int)getpid(), mode == PG_FAULT_SPIN ? "SPINNING" : "DEADLOCKED");
    uint64_t end = pg_now_ns() + 5000000000ULL;
    if (mode == PG_FAULT_SPIN) {
        volatile double x = 1.0;
        while (pg_now_ns() < end) { for (int i = 0; i < 10000; i++) x = x * 1.0000001 + 1e-9; }
    } else {
        struct timespec ts = { (time_t)(end / 1000000000ULL), (long)(end % 1000000000ULL) };
        (void)sem_timedwait_monotonic(&g_never, &ts);
    }
    g_fault_mode = PG_FAULT_NONE;  /* safety net expired */
}

static int io_devctl(resmgr_context_t *ctp, io_devctl_t *msg, pg_ocb_t *ocb) {
    int sts = iofunc_devctl_default(ctp, msg, &ocb->hdr);
    if (sts != _RESMGR_DEFAULT) return sts;

    switch (msg->i.dcmd) {
    case PG_DCMD_STEP_AND_READ: {
        if (!ocb->is_ctrl) return EPERM;
        if (msg->i.nbytes < sizeof(pg_step_io_t)) return EINVAL;
        uint32_t fm = g_fault_mode;
        if (fm == PG_FAULT_HANG || fm == PG_FAULT_SPIN) {
            simulate_stuck_handler(fm);
            return EIO;
        }
        pg_step_io_t io;
        memcpy(&io, _DEVCTL_DATA(msg->i), sizeof(io));
        g_regs->cmd_torque_nm = io.cmd_torque_nm;
        __atomic_thread_fence(__ATOMIC_RELEASE);
        g_regs->cmd_seq = g_regs->cmd_seq + 1U;
        fill_reply(&io);
        g_steps++;
        memset(&msg->o, 0, sizeof(msg->o));
        msg->o.nbytes = sizeof(io);
        memcpy(_DEVCTL_DATA(msg->o), &io, sizeof(io));
        return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o) + sizeof(io));
    }
    case PG_DCMD_INJECT_FAULT: {
        if (!ocb->is_root) return EPERM;
        if (msg->i.nbytes < sizeof(pg_fault_cmd_t)) return EINVAL;
        pg_fault_cmd_t cmd;
        memcpy(&cmd, _DEVCTL_DATA(msg->i), sizeof(cmd));
        g_fault_mode = (cmd.fault_mode == PG_FAULT_HANG || cmd.fault_mode == PG_FAULT_SPIN)
                       ? cmd.fault_mode : PG_FAULT_NONE;
        slog2f(g_slog, 0, SLOG2_WARNING, "sensor_rm[%d] software fault mode=%u armed",
               (int)getpid(), g_fault_mode);
        memset(&msg->o, 0, sizeof(msg->o));
        return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o));
    }
    default:
        return ENOSYS;
    }
}

static int io_read(resmgr_context_t *ctp, io_read_t *msg, pg_ocb_t *ocb) {
    int status = iofunc_read_verify(ctp, msg, &ocb->hdr, NULL);
    if (status != EOK) return status;
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) return ENOSYS;
    pg_step_io_t io;
    memset(&io, 0, sizeof(io));
    fill_reply(&io);
    char buf[320];
    int len = snprintf(buf, sizeof(buf),
        "driver_pid=%d uid=%d steps=%llu hw_tick=%llu angle=%.4f motor_angle=%.4f vel=%.4f "
        "tau_motor=%.3f tau_model=%.3f drive_sto=%u wdt_latched=%u wdt_trips=%u denied_opens=%u\n",
        (int)getpid(), (int)getuid(), (unsigned long long)g_steps, (unsigned long long)io.hw_tick,
        io.angle_rad, io.motor_angle_rad, io.vel_rad_s, io.measured_torque_nm, io.model_torque_nm,
        io.drive_sto, io.drive_wdt_latched, io.drive_wdt_trips, g_denied_opens);
    if (ocb->hdr.offset >= len) {
        _IO_SET_READ_NBYTES(ctp, 0);
        return _RESMGR_NPARTS(0);
    }
    size_t avail = (size_t)(len - ocb->hdr.offset);
    size_t n = (msg->i.nbytes < avail) ? msg->i.nbytes : avail;
    MsgReply(ctp->rcvid, (long)n, buf + ocb->hdr.offset, n);
    ocb->hdr.offset += (off_t)n;
    return _RESMGR_NOREPLY;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    g_slog = pg_slog_init("pg_sensor_rm");
    sem_init(&g_never, 0, 0);

    struct sched_param sp = { .sched_priority = PG_PRIO_SENSOR_RM };
    sched_setscheduler(0, SCHED_FIFO, &sp);

    for (int i = 0; i < 100 && !g_regs; i++) {
        g_regs = pg_shm_map(PG_SHM_HW_REGS, sizeof(pg_hw_regs_t), 1);
        if (!g_regs || g_regs->magic != PG_HW_MAGIC) {
            if (g_regs) { munmap(g_regs, sizeof(*g_regs)); g_regs = NULL; }
            usleep(10000);
        }
    }
    if (!g_regs) { fprintf(stderr, "[sensor_rm] no drive registers at %s\n", PG_SHM_HW_REGS); return EXIT_FAILURE; }

    dispatch_t *dpp = dispatch_create();
    if (!dpp) { perror("dispatch_create"); return EXIT_FAILURE; }

    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max = 2;
    rattr.msg_max_size = 2048;

    static resmgr_connect_funcs_t connect_funcs;
    static resmgr_io_funcs_t io_funcs;
    static iofunc_attr_t attr;
    static iofunc_funcs_t ocb_funcs = { _IOFUNC_NFUNCS, pg_ocb_calloc, pg_ocb_free, NULL, NULL, NULL };
    static iofunc_mount_t mount;

    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
    connect_funcs.open = io_open;
    io_funcs.read = io_read;
    io_funcs.devctl = io_devctl;

    memset(&mount, 0, sizeof(mount));
    mount.funcs = &ocb_funcs;
    mount.conf = IOFUNC_PC_ACL;
    iofunc_attr_init(&attr, S_IFCHR | 0600, NULL, NULL);
    attr.uid = PG_UID_CTRL;
    attr.gid = PG_GID_CTRL;
    attr.mount = &mount;

    int id = resmgr_attach(dpp, &rattr, PG_SENSOR_PATH, _FTYPE_ANY, 0,
                           &connect_funcs, &io_funcs, &attr);
    if (id == -1) { perror("resmgr_attach"); return EXIT_FAILURE; }

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    if (!ctp) { perror("dispatch_context_alloc"); return EXIT_FAILURE; }

    /* PRIORITY 1..69 is kept so the controller's io thread (69) can still
     * boost this server through priority inheritance; without it QNX caps a
     * non-root server's inherited priority at 63. */
    static const pg_keep_t keep[] = {
        { PROCMGR_AID_TRACE, 0, 0 },
        { PROCMGR_AID_PRIORITY, 0, 0 },
    };
    int denied = pg_drop_privileges(PG_UID_SENSOR_RM, PG_GID_HWBUS, keep, 2);
    slog2f(g_slog, 0, SLOG2_INFO, "sensor_rm[%d] serving %s uid=%d prio=%d denied+locked=%d",
           (int)getpid(), PG_SENSOR_PATH, (int)getuid(), PG_PRIO_SENSOR_RM, denied);
    printf("[sensor_rm] PID %d uid %d serving %s (0600 owner uid %d, prio %d, %d abilities locked)\n",
           (int)getpid(), (int)getuid(), PG_SENSOR_PATH, PG_UID_CTRL, PG_PRIO_SENSOR_RM, denied);
    fflush(stdout);

    for (;;) {
        dispatch_context_t *c = dispatch_block(ctp);
        if (!c) {
            if (errno == EINTR) continue;
            break;
        }
        ctp = c;
        dispatch_handler(ctp);
    }
    return EXIT_SUCCESS;
}
