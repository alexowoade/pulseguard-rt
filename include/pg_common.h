/*
 * PulseGuard-RT common runtime helpers (header-only, QNX SDP 8.0).
 */
#ifndef PG_COMMON_H
#define PG_COMMON_H

#include "pulseguard_proto.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/procmgr.h>
#include <sys/slog2.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static inline uint64_t pg_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* ---------- Seqlock (single writer, many lock-free readers) ---------- */
static inline uint32_t pg_seq_write_begin(volatile uint32_t *seq) {
    uint32_t s = __atomic_load_n(seq, __ATOMIC_RELAXED);
    __atomic_store_n(seq, s + 1U, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    return s;
}

static inline void pg_seq_write_end(volatile uint32_t *seq, uint32_t s) {
    __atomic_store_n(seq, s + 2U, __ATOMIC_RELEASE);
}

/* Copies *src to *dst consistently. Returns 0 on success, -1 if the writer
 * kept the block busy for every bounded retry (never blocks the caller). */
static inline int pg_seq_read(const volatile uint32_t *seq, void *dst,
                              const volatile void *src, size_t n) {
    for (int tries = 0; tries < 16; tries++) {
        uint32_t s1 = __atomic_load_n(seq, __ATOMIC_ACQUIRE);
        if (s1 & 1U) continue;
        memcpy(dst, (const void *)src, n);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint32_t s2 = __atomic_load_n(seq, __ATOMIC_RELAXED);
        if (s1 == s2) return 0;
    }
    return -1;
}

/* ---------- slog2 ---------- */
static inline slog2_buffer_t pg_slog_init(const char *set_name) {
    slog2_buffer_set_config_t cfg;
    slog2_buffer_t buf = NULL;
    memset(&cfg, 0, sizeof(cfg));
    cfg.buffer_set_name = set_name;
    cfg.num_buffers = 1;
    cfg.verbosity_level = SLOG2_INFO;
    cfg.buffer_config[0].buffer_name = "main";
    cfg.buffer_config[0].num_pages = 4;
    if (slog2_register(&cfg, &buf, 0) == -1) return NULL;
    return buf;
}

/* ---------- Shared memory ---------- */
/* Create (or reuse) a shared object owned by uid:gid with the given mode,
 * map it read-write. Call while still root. */
static inline void *pg_shm_create(const char *name, size_t size, mode_t mode,
                                  uid_t uid, gid_t gid) {
    int fd = shm_open(name, O_CREAT | O_RDWR, mode);
    if (fd == -1) return NULL;
    (void)fchown(fd, uid, gid);
    (void)fchmod(fd, mode);
    struct stat st;
    if (fstat(fd, &st) == 0 && (size_t)st.st_size < size) {
        if (ftruncate(fd, (off_t)size) == -1) { close(fd); return NULL; }
    }
    void *p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    return (p == MAP_FAILED) ? NULL : p;
}

/* Map an existing shared object. writable=0 maps PROT_READ from an O_RDONLY
 * descriptor, so the kernel refuses any write through this mapping. */
static inline void *pg_shm_map(const char *name, size_t size, int writable) {
    int fd = shm_open(name, writable ? O_RDWR : O_RDONLY, 0);
    if (fd == -1) return NULL;
    struct stat st;
    if (fstat(fd, &st) == -1 || (size_t)st.st_size < size) { close(fd); errno = EAGAIN; return NULL; }
    void *p = mmap(NULL, size, writable ? (PROT_READ | PROT_WRITE) : PROT_READ,
                   MAP_SHARED, fd, 0);
    close(fd);
    return (p == MAP_FAILED) ? NULL : p;
}

/* ---------- Privilege drop ----------
 * 1. setgroups/setgid/setuid to a dedicated non-root identity.
 * 2. For every procmgr ability (0..PROCMGR_AID_MAX), in both the root and
 *    non-root domains, DENY + LOCK unless it is on the keep list. A kept
 *    ability is ALLOWED + LOCKED for the non-root domain only, optionally
 *    restricted to a subrange [lo, hi] (hi == 0 means no subrange).
 * Locked abilities cannot be changed again by this process, so a later
 * compromise cannot re-enable them. Returns the number of abilities denied,
 * or -1 if the identity change failed. */
typedef struct { unsigned id; uint64_t lo, hi; } pg_keep_t;

static inline int pg_drop_privileges(uid_t uid, gid_t gid, const pg_keep_t *keep, int nkeep) {
    int denied = 0;
    /* Phase 1, still root: grant the non-root keep list, deny + lock the rest.
     * (A non-root process can no longer grant itself anything.) SETUID and
     * SETGID stay open until the identity change below. */
    for (unsigned id = 0; id <= PROCMGR_AID_MAX; id++) {
        if (id == PROCMGR_AID_SETUID || id == PROCMGR_AID_SETGID) continue;
        const pg_keep_t *k = NULL;
        for (int i = 0; i < nkeep; i++) if (keep[i].id == id) k = &keep[i];
        if (k && k->hi) {
            (void)procmgr_ability(0,
                PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AOP_SUBRANGE | PROCMGR_AOP_LOCK | id,
                k->lo, k->hi,
                PROCMGR_ADN_ROOT    | PROCMGR_AOP_DENY  | PROCMGR_AOP_LOCK | id,
                PROCMGR_AID_EOL);
        } else if (k) {
            (void)procmgr_ability(0,
                PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AOP_LOCK | id,
                PROCMGR_ADN_ROOT    | PROCMGR_AOP_DENY  | PROCMGR_AOP_LOCK | id,
                PROCMGR_AID_EOL);
        } else if (procmgr_ability(0,
                PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | id,
                PROCMGR_ADN_ROOT    | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | id,
                PROCMGR_AID_EOL) == EOK) {
            denied++;
        }
    }
    /* Phase 2: become the dedicated identity */
    if (uid != 0) {
        gid_t g = gid;
        if (setgroups(1, &g) == -1) return -1;
        if (setgid(gid) == -1) return -1;
        if (setuid(uid) == -1) return -1;
        if (getuid() != uid || geteuid() != uid) return -1;
    }
    /* Phase 3: no way back */
    if (procmgr_ability(0,
            PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_SETUID,
            PROCMGR_ADN_ROOT    | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_SETUID,
            PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_SETGID,
            PROCMGR_ADN_ROOT    | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_SETGID,
            PROCMGR_AID_EOL) == EOK) {
        denied += 2;
    }
    return denied;
}

#endif /* PG_COMMON_H */
