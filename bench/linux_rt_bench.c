#define _GNU_SOURCE
#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#define CYCLES 10000
#define PERIOD_NS 1000000LL

static volatile int g_storm_run = 0;

static void *cpu_storm_worker(void *arg) {
    (void)arg;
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

static stats_t run_phase(int with_storm, int storm_threads) {
    pthread_t *tids = NULL;
    if (with_storm && storm_threads > 0) {
        g_storm_run = 1;
        tids = calloc((size_t)storm_threads, sizeof(pthread_t));
        for (int i = 0; i < storm_threads; i++) {
            pthread_create(&tids[i], NULL, cpu_storm_worker, NULL);
        }
        usleep(100000); /* let storm saturate CPUs */
    }

    double *jit = malloc(sizeof(double) * CYCLES);
    struct timespec next, now;
    clock_gettime(CLOCK_MONOTONIC, &next);

    /* Lightweight 1 kHz rigid-body PD computation matching safety_ctrl workload */
    double ang = 0.0, vel = 0.0;
    for (int i = 0; i < CYCLES; i++) {
        next.tv_nsec += PERIOD_NS;
        if (next.tv_nsec >= 1000000000LL) {
            next.tv_sec += 1;
            next.tv_nsec -= 1000000000LL;
        }
        clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL);
        clock_gettime(CLOCK_MONOTONIC, &now);

        long long diff_ns = (now.tv_sec - next.tv_sec) * 1000000000LL +
                            (now.tv_nsec - next.tv_nsec);
        double us = fabs((double)diff_ns) / 1000.0;
        jit[i] = us;

        double tgt = 0.65 * sin(2.0 * 3.14159265 * 0.25 * (i * 0.001));
        double tau = 28.0 * (tgt - ang) - 3.2 * vel;
        vel += (tau - 0.15 * vel) * 0.001;
        ang += vel * 0.001;
    }

    if (with_storm && storm_threads > 0) {
        g_storm_run = 0;
        for (int i = 0; i < storm_threads; i++) {
            pthread_join(tids[i], NULL);
        }
        free(tids);
    }

    stats_t s = {0};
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
    struct utsname u;
    uname(&u);
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    int storm_threads = (int)(ncpu * 2);
    if (storm_threads < 4) storm_threads = 4;

    fprintf(stderr, "[linux_rt_bench] Running 10s nominal (10,000 cycles) on %s %s (%ld CPUs)...\n",
            u.sysname, u.release, ncpu);
    stats_t nom = run_phase(0, 0);

    fprintf(stderr, "[linux_rt_bench] Running 10s under 100%% AI CPU storm (%d worker threads)...\n",
            storm_threads);
    stats_t st = run_phase(1, storm_threads);

    printf("{\n"
           "  \"os\": \"%s %s %s\",\n"
           "  \"scheduler\": \"Linux default SCHED_OTHER (CFS/EEVDF, no PREEMPT_RT)\",\n"
           "  \"cpus\": %ld,\n"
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
