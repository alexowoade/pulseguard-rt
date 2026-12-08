#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/neutrino.h>
#include <sys/siginfo.h>
#include <sys/syspage.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#define CYCLES 10000
#define WARMUP 20

static volatile int g_storm_run = 0;

static void *cpu_storm_worker(void *arg) {
    (void)arg;
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = 15;
    sp.sched_ss_low_priority = 5;
    sp.sched_ss_repl_period.tv_sec = 0;
    sp.sched_ss_repl_period.tv_nsec = 100000000L;
    sp.sched_ss_init_budget.tv_sec = 0;
    sp.sched_ss_init_budget.tv_nsec = 15000000L;
    sp.sched_ss_max_repl = 4;
    pthread_setschedparam(pthread_self(), SCHED_SPORADIC, &sp);

    volatile double acc = 1.0001;
    while (g_storm_run) {
        for (int i = 0; i < 4096; i++) {
            acc = sin(acc) * cos(acc) + sqrt(fabs(acc) + 1.0);
        }
    }
    return NULL;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

typedef struct {
    double p50, p95, p99, p999, max_us;
    int over_200, over_500, over_800, over_1000;
} stats_t;

static stats_t run_phase(int with_storm, int storm_threads, uint64_t cps) {
    pthread_t *tids = NULL;
    if (with_storm && storm_threads > 0) {
        g_storm_run = 1;
        tids = calloc((size_t)storm_threads, sizeof(pthread_t));
        for (int i = 0; i < storm_threads; i++) {
            pthread_create(&tids[i], NULL, cpu_storm_worker, NULL);
        }
        usleep(100000);
    }

    int chid = ChannelCreate(0);
    int coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);

    struct sigevent ev;
    SIGEV_PULSE_INIT(&ev, coid, 60, _PULSE_CODE_MINAVAIL, 0);

    timer_t tid;
    timer_create(CLOCK_MONOTONIC, &ev, &tid);

    struct itimerspec its;
    its.it_value.tv_sec = 0;
    its.it_value.tv_nsec = 1000000L;
    its.it_interval.tv_sec = 0;
    its.it_interval.tv_nsec = 1000000L;
    timer_settime(tid, 0, &its, NULL);

    double *jit = malloc(sizeof(double) * CYCLES);
    struct _pulse pulse;
    uint64_t prev = 0;
    double ang = 0.0, vel = 0.0;

    for (int i = 0; i < WARMUP + CYCLES; i++) {
        MsgReceivePulse(chid, &pulse, sizeof(pulse), NULL);
        uint64_t now = ClockCycles();
        if (i >= WARMUP) {
            int idx = i - WARMUP;
            double dt_us = ((double)(now - prev) * 1e6) / (double)cps;
            jit[idx] = fabs(dt_us - 1000.0);

            double tgt = 0.65 * sin(2.0 * 3.14159265 * 0.25 * (idx * 0.001));
            double tau = 28.0 * (tgt - ang) - 3.2 * vel;
            vel += (tau - 0.15 * vel) * 0.001;
            ang += vel * 0.001;
        }
        prev = now;
    }

    timer_delete(tid);
    ConnectDetach(coid);
    ChannelDestroy(chid);

    if (with_storm && storm_threads > 0) {
        g_storm_run = 0;
        for (int i = 0; i < storm_threads; i++) {
            pthread_join(tids[i], NULL);
        }
        free(tids);
    }

    stats_t s;
    memset(&s, 0, sizeof(s));
    for (int i = 0; i < CYCLES; i++) {
        if (jit[i] > 200.0) s.over_200++;
        if (jit[i] > 500.0) s.over_500++;
        if (jit[i] > 800.0) s.over_800++;
        if (jit[i] > 1000.0) s.over_1000++;
    }
    qsort(jit, CYCLES, sizeof(double), cmp_double);
    s.p50    = jit[(int)(CYCLES * 0.50)];
    s.p95    = jit[(int)(CYCLES * 0.95)];
    s.p99    = jit[(int)(CYCLES * 0.99)];
    s.p999   = jit[(int)(CYCLES * 0.999)];
    s.max_us = jit[CYCLES - 1];
    free(jit);
    return s;
}

int main(void) {
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = 60;
    pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);

    struct utsname u;
    uname(&u);
    unsigned ncpu = _syspage_ptr->num_cpu;
    uint64_t cps = SYSPAGE_ENTRY(qtime)->cycles_per_sec;
    int storm_threads = (int)(ncpu * 2);
    if (storm_threads < 4) storm_threads = 4;

    fprintf(stderr, "[qnx_rt_bench] Running 10s nominal on %s %s (%u vCPUs, cps=%llu)...\n",
            u.sysname, u.release, ncpu, (unsigned long long)cps);
    stats_t nom = run_phase(0, 0, cps);

    fprintf(stderr, "[qnx_rt_bench] Running 10s under 100%% AI CPU storm (%d SCHED_SPORADIC threads)...\n",
            storm_threads);
    stats_t st = run_phase(1, storm_threads, cps);

    printf("{\n"
           "  \"os\": \"%s %s %s\",\n"
           "  \"scheduler\": \"QNX 8.0 SCHED_FIFO prio 60 vs SCHED_SPORADIC 15s->5s\",\n"
           "  \"cpus\": %u,\n"
           "  \"cycles_per_phase\": %d,\n"
           "  \"storm_threads\": %d,\n"
           "  \"nominal\": {\"p50_us\": %.1f, \"p95_us\": %.1f, \"p99_us\": %.1f, \"p999_us\": %.1f, \"max_us\": %.1f, \"over_200us\": %d, \"over_500us\": %d, \"over_800us\": %d, \"missed_1ms\": %d},\n"
           "  \"cpu_storm\": {\"p50_us\": %.1f, \"p95_us\": %.1f, \"p99_us\": %.1f, \"p999_us\": %.1f, \"max_us\": %.1f, \"over_200us\": %d, \"over_500us\": %d, \"over_800us\": %d, \"missed_1ms\": %d}\n"
           "}\n",
           u.sysname, u.release, u.machine, ncpu, CYCLES, storm_threads,
           nom.p50, nom.p95, nom.p99, nom.p999, nom.max_us,
           nom.over_200, nom.over_500, nom.over_800, nom.over_1000,
           st.p50, st.p95, st.p99, st.p999, st.max_us,
           st.over_200, st.over_500, st.over_800, st.over_1000);
    return 0;
}
