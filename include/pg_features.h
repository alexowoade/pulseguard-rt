/*
 * PulseGuard-RT anomaly features (portable C99, header-only).
 * Shared by anomaly_sidecar on QNX and by the host dataset generator.
 * Evaluated at 50 Hz (every 20 ms).
 */
#ifndef PG_FEATURES_H
#define PG_FEATURES_H

#include <math.h>
#include <string.h>

#define PG_FEAT_N        4
#define PG_FEAT_WIN      16       /* 16 frames = 320 ms */
#define PG_FEAT_DT       0.02
#define PG_SCORE_EMA     0.30f

/* Normalization constants (kept in one place so training == runtime) */
#define PG_FEAT_RES_NORM   4.0f    /* Nm   */
#define PG_FEAT_DISC_NORM  0.25f   /* rad  */
#define PG_FEAT_SLOPE_NORM 50.0f   /* Nm/s */

typedef struct {
    float ring[PG_FEAT_WIN];
    int   idx;
    int   filled;
    float prev_res;
} pg_feat_state_t;

static inline void pg_feat_reset(pg_feat_state_t *f) { memset(f, 0, sizeof(*f)); }

/* residual_nm: motor torque - model torque (signed)
 * enc_disc_rad: |joint encoder - motor encoder| */
static inline void pg_feat_update(pg_feat_state_t *f, float residual_nm,
                                  float enc_disc_rad, float out[PG_FEAT_N]) {
    float r = fabsf(residual_nm);
    float slope = fabsf(r - f->prev_res) / (float)PG_FEAT_DT;
    f->prev_res = r;
    f->ring[f->idx] = r;
    f->idx = (f->idx + 1) % PG_FEAT_WIN;
    if (f->filled < PG_FEAT_WIN) f->filled++;
    float ss = 0.0f;
    for (int i = 0; i < f->filled; i++) ss += f->ring[i] * f->ring[i];
    float rms = sqrtf(ss / (float)f->filled);
    out[0] = r / PG_FEAT_RES_NORM;
    out[1] = rms / PG_FEAT_RES_NORM;
    out[2] = fabsf(enc_disc_rad) / PG_FEAT_DISC_NORM;
    out[3] = slope / PG_FEAT_SLOPE_NORM;
}

#endif /* PG_FEATURES_H */
