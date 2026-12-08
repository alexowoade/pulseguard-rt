/*
 * PulseGuard-RT control law (portable C99, header-only).
 * Shared by safety_ctrl on QNX and by the host dataset generator.
 */
#ifndef PG_CONTROL_LAW_H
#define PG_CONTROL_LAW_H

#include <math.h>

#define PG_TRAJ_FREQ_HZ        0.25
#define PG_TRAJ_AMP_RAD        0.65
#define PG_TRAJ_AMP_DERATED    0.30
#define PG_REF_SLEW_PER_TICK   0.0012   /* 1.2 rad/s bumpless reference slew */
#define PG_KP                  12.0
#define PG_KP_DERATED          7.0
#define PG_KD                  2.6
#define PG_TAU_MAX             13.5
#define PG_TAU_MAX_DERATED     6.5

typedef struct {
    double ref;          /* slew-limited reference */
} pg_ctrl_law_t;

/* Advance the slew-limited reference toward the desired trajectory.
 * hold=1 (STO or recovering) makes the reference track the joint so the
 * restart is bumpless. */
static inline void pg_ctrl_ref_step(pg_ctrl_law_t *c, double t_sec, int derated,
                                    int hold, double angle_meas,
                                    double amp, double freq) {
    double a = derated ? fmin(amp, PG_TRAJ_AMP_DERATED) : amp;
    double desired = a * sin(6.283185307179586 * freq * t_sec);
    if (hold) { c->ref = angle_meas; return; }
    double d = desired - c->ref;
    if (d > PG_REF_SLEW_PER_TICK) d = PG_REF_SLEW_PER_TICK;
    if (d < -PG_REF_SLEW_PER_TICK) d = -PG_REF_SLEW_PER_TICK;
    c->ref += d;
}

/* PD + gravity compensation, saturated. */
static inline double pg_ctrl_torque(const pg_ctrl_law_t *c, int derated,
                                    double angle_meas, double vel_meas) {
    double kp = derated ? PG_KP_DERATED : PG_KP;
    double lim = derated ? PG_TAU_MAX_DERATED : PG_TAU_MAX;
    double tau = kp * (c->ref - angle_meas) - PG_KD * vel_meas + 2.20 * sin(angle_meas);
    if (tau > lim) tau = lim;
    if (tau < -lim) tau = -lim;
    return tau;
}

#endif /* PG_CONTROL_LAW_H */
