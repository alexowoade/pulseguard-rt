/*
 * rt_bench — one source, two OSes. 1 kHz periodic task latency under load.
 *
 * Identical on QNX and Linux:
 *   - workload per cycle (PD step of the joint model)
 *   - CPU storm: 2 x ncpu busy threads in the OS default scheduling class
 *     (Linux SCHED_OTHER nice 0, QNX SCHED_RR prio 10)
 *   - metrics, computed from CLOCK_MONOTONIC wake stamps:
 *       period jitter  |t_i - t_{i-1} - 1 ms|
 *       missed         periods with no wake: sum of round(dt / 1 ms) - 1
 *     (period based on purpose: an "ideal schedule" anchor drifts with each
 *     OS's timer granularity and would measure the clock, not the scheduler)
 * Only the wake mechanism is native to each OS:
 *   QNX    periodic timer_create() + SIGEV_PULSE at the thread's own
 *          priority, TIMER_PRECISE, MsgReceivePulse()  (--nanosleep: clock_nanosleep)
 *   Linux  clock_nanosleep(TIMER_ABSTIME)  (cyclictest style)
 *
 * usage: rt_bench [--rt] [--cycles N] [--prio P]
 *   --rt   measuring thread SCHED_FIFO (default prio 70); otherwise it runs
 *          in the default class like the storm (needs root on Linux)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
#ifdef __QNX__
#include <sys/neutrino.h>
#include <sys/syspage.h>
#endif

#define PERIOD_NS 1000000LL
#define WARMUP    200

static volatile int g_storm;
static unsigned g_cycles = 10000;
static int g_nanosleep = 0;   /* QNX: use clock_nanosleep like Linux */
static int g_pulse_prio = -1; /* QNX: explicit pulse priority (default: thread prio) */
static int g_precise = 1;     /* QNX: TIMER_PRECISE, as safety_ctrl uses (--no-precise to disable) */

static int64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static void *storm_worker(void *arg) {
    (void)arg;
    volatile double acc = 1.0001;
    while (g_storm) for (int i = 0; i < 4096; i++) acc = sin(acc) * cos(acc) + sqrt(fabs(acc) + 1.0);
    return NULL;
}

static int cmp_d(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

typedef struct {
    double jit_p50, jit_p99, jit_p999, jit_max;
    int missed, over_50, over_100, over_200, over_500;
} stats_t;

static double pct(double *v, int n, double p) { return v[(int)((n - 1) * p)]; }

static stats_t run_phase(int storm_threads) {
    pthread_t *tids = NULL;
    if (storm_threads) {
        g_storm = 1;
        tids = calloc((size_t)storm_threads, sizeof(*tids));
        pthread_attr_t a;
        pthread_attr_init(&a);
        pthread_attr_setinheritsched(&a, PTHREAD_EXPLICIT_SCHED);
#ifdef __QNX__
        struct sched_param sp = { .sched_priority = 10 };
        pthread_attr_setschedpolicy(&a, SCHED_RR);
#else
        struct sched_param sp = { .sched_priority = 0 };
        pthread_attr_setschedpolicy(&a, SCHED_OTHER);
#endif
        pthread_attr_setschedparam(&a, &sp);
        for (int i = 0; i < storm_threads; i++) pthread_create(&tids[i], &a, storm_worker, NULL);
        pthread_attr_destroy(&a);
        usleep(200000);
    }

    int total = WARMUP + (int)g_cycles;
    int64_t *t = malloc(sizeof(int64_t) * (size_t)total);
    double ang = 0, vel = 0;

#ifdef __QNX__
    struct timespec next;
    clock_gettime(CLOCK_MONOTONIC, &next);
    int chid = ChannelCreate(_NTO_CHF_PRIVATE);
    int coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);
    struct sigevent ev;
    struct sched_param me; int pol;
    pthread_getschedparam(pthread_self(), &pol, &me);
    SIGEV_PULSE_INIT(&ev, coid, g_pulse_prio > 0 ? g_pulse_prio : me.sched_priority, _PULSE_CODE_MINAVAIL, 0);
    timer_t tid;
    timer_create(CLOCK_MONOTONIC, &ev, &tid);
    struct itimerspec its = { { 0, PERIOD_NS }, { 0, PERIOD_NS } };
    if (!g_nanosleep) timer_settime(tid, g_precise ? TIMER_PRECISE : 0, &its, NULL);
    struct _pulse pulse;
#else
    struct timespec next;
    clock_gettime(CLOCK_MONOTONIC, &next);
#endif

    for (int i = 0; i < total; i++) {
#ifdef __QNX__
        if (g_nanosleep) {
            next.tv_nsec += PERIOD_NS;
            if (next.tv_nsec >= 1000000000L) { next.tv_nsec -= 1000000000L; next.tv_sec++; }
            while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL) == EINTR) {}
        } else {
            MsgReceivePulse(chid, &pulse, sizeof(pulse), NULL);
        }
#else
        next.tv_nsec += PERIOD_NS;
        if (next.tv_nsec >= 1000000000L) { next.tv_nsec -= 1000000000L; next.tv_sec++; }
        while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL) == EINTR) {}
#endif
        t[i] = now_ns();
        double tgt = 0.65 * sin(2.0 * 3.14159265 * 0.25 * (i * 0.001));
        double tau = 12.0 * (tgt - ang) - 2.6 * vel + 2.2 * sin(ang);
        vel += (tau - 0.45 * vel - 2.2 * sin(ang)) / 0.18 * 0.001;
        ang += vel * 0.001;
    }

#ifdef __QNX__
    timer_delete(tid);
    ConnectDetach(coid);
    ChannelDestroy(chid);
#endif
    if (storm_threads) {
        g_storm = 0;
        for (int i = 0; i < storm_threads; i++) pthread_join(tids[i], NULL);
        free(tids);
    }

    double *jit = malloc(sizeof(double) * (size_t)g_cycles);
    stats_t s;
    memset(&s, 0, sizeof(s));
    for (int i = 0; i < (int)g_cycles; i++) {
        int k = WARMUP + i;
        double dt = (double)(t[k] - t[k - 1]);
        jit[i] = fabs(dt - PERIOD_NS) / 1000.0;
        long lost = lround(dt / PERIOD_NS) - 1;
        if (lost > 0) s.missed += (int)lost;
        if (jit[i] > 50.0) s.over_50++;
        if (jit[i] > 100.0) s.over_100++;
        if (jit[i] > 200.0) s.over_200++;
        if (jit[i] > 500.0) s.over_500++;
    }
    qsort(jit, (size_t)g_cycles, sizeof(double), cmp_d);
    s.jit_p50 = pct(jit, (int)g_cycles, 0.5);   s.jit_p99 = pct(jit, (int)g_cycles, 0.99);
    s.jit_p999 = pct(jit, (int)g_cycles, 0.999); s.jit_max = jit[g_cycles - 1U];
    free(jit); free(t);
    return s;
}

static void print_stats(const char *name, const stats_t *s, int last) {
    printf("    \"%s\": {\"period_jitter_us\": {\"p50\": %.1f, \"p99\": %.1f, \"p999\": %.1f, \"max\": %.1f}, "
           "\"jitter_over_50us\": %d, \"jitter_over_100us\": %d, \"jitter_over_200us\": %d, \"jitter_over_500us\": %d, "
           "\"missed_periods\": %d}%s\n",
           name, s->jit_p50, s->jit_p99, s->jit_p999, s->jit_max,
           s->over_50, s->over_100, s->over_200, s->over_500, s->missed, last ? "" : ",");
}

int main(int argc, char **argv) {
    int rt = 0, prio = 70;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--rt")) rt = 1;
        else if (!strcmp(argv[i], "--cycles") && i + 1 < argc) g_cycles = (unsigned)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--prio") && i + 1 < argc) prio = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--nanosleep")) g_nanosleep = 1;
        else if (!strcmp(argv[i], "--no-precise")) g_precise = 0;
        else if (!strcmp(argv[i], "--pulse-prio") && i + 1 < argc) g_pulse_prio = atoi(argv[++i]);
    }
    if (g_cycles < 100U || g_cycles > 1000000U) g_cycles = 10000U;
    const char *sched_desc;
    int rt_ok = 1;
    if (rt) {
        struct sched_param sp = { .sched_priority = prio };
        if (pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp) != 0) rt_ok = 0;
#ifndef __QNX__
        mlockall(MCL_CURRENT | MCL_FUTURE);
#endif
        sched_desc = "SCHED_FIFO";
    } else {
#ifdef __QNX__
        sched_desc = "SCHED_RR 10 (QNX default)";
#else
        sched_desc = "SCHED_OTHER (Linux default)";
#endif
    }
    if (rt && !rt_ok) { fprintf(stderr, "rt_bench: SCHED_FIFO %d refused (%s)\n", prio, strerror(errno)); return 2; }

    struct utsname u;
    uname(&u);
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
#ifdef __QNX__
    ncpu = _syspage_ptr->num_cpu;
#endif
    int storm = (int)(2 * ncpu);
    fprintf(stderr, "[rt_bench] %s %s, %ld CPUs, %s, %u cycles per phase\n", u.sysname, u.release, ncpu,
            sched_desc, g_cycles);
    stats_t nom = run_phase(0);
    fprintf(stderr, "[rt_bench] storm phase: %d busy threads in the default class\n", storm);
    stats_t st = run_phase(storm);

    printf("{\n  \"os\": \"%s %s %s\",\n  \"cpus\": %ld,\n  \"measuring_thread\": \"%s%s%d\",\n"
           "  \"wake_mechanism\": \"%s\",\n  \"storm_threads\": %d,\n  \"cycles_per_phase\": %u,\n  \"phases\": {\n",
           u.sysname, u.release, u.machine, ncpu, sched_desc, rt ? " prio " : "", rt ? prio : 0,
#ifdef __QNX__
           g_nanosleep ? "clock_nanosleep TIMER_ABSTIME" : (g_precise ? "timer_create + SIGEV_PULSE + MsgReceivePulse, TIMER_PRECISE" : "timer_create + SIGEV_PULSE + MsgReceivePulse"),
#else
           "clock_nanosleep TIMER_ABSTIME",
#endif
           storm, g_cycles);
    print_stats("idle", &nom, 0);
    print_stats("cpu_storm", &st, 1);
    printf("  }\n}\n");
    return 0;
}
