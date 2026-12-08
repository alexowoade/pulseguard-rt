/*
 * PulseGuard-RT joint + servo-drive model (portable C99, header-only).
 *
 * The same code runs in two places:
 *   - joint_hw on QNX (the simulated hardware, 1 kHz)
 *   - ml/gen_dataset on the host (training/evaluation data)
 * so the ML model is trained on exactly the physics it will see at runtime.
 *
 * Plant: single revolute joint, J*a = tau_delivered - b*v - g*sin(q) - f_extra
 * Sensors: joint-side encoder (can drift), motor-side encoder (reference),
 *          velocity estimate, phase-current torque estimate.
 * Observer: inverse-dynamics expected torque using measured kinematics, so
 *          residual = motor torque - expected torque exposes friction and
 *          commutation errors.
 */
#ifndef PG_JOINT_MODEL_H
#define PG_JOINT_MODEL_H

#include <math.h>
#include <stdint.h>

#define PG_DT_SEC          0.001
#define PG_JOINT_INERTIA   0.18
#define PG_JOINT_DAMPING   0.45
#define PG_JOINT_GRAV_NM   2.20
#define PG_BRAKE_TORQUE_NM 25.0
#define PG_ENDSTOP_RAD     1.75
#define PG_POLE_PAIRS      2.0
#define PG_ENC_RES_RAD     (6.283185307179586 / 131072.0) /* 17-bit encoder */

#define PG_NOISE_VEL       0.002  /* rad/s  */
#define PG_NOISE_TORQUE    0.05   /* Nm     */
#define PG_NOISE_ENC       0.0002 /* rad    */
#define PG_ACC_EMA_ALPHA   0.05

#define PG_WEAR_RAMP_MS    1500.0
#define PG_WEAR_MAX_NM     9.0
#define PG_DRIFT_RAMP_MS   1200.0
#define PG_DRIFT_MAX_RAD   0.35

typedef struct {
    double angle;        /* true joint angle */
    double vel;          /* true velocity    */
    double vel_meas_prev;
    double acc_est;
    uint64_t rng;
    uint32_t fault_mode;     /* 0 none, 2 wear, 3 drift (pg_fault_mode_t) */
    double   fault_severity;
    uint64_t fault_ticks;
    /* nuisance used only by the dataset generator: torque-sensor EMI bursts */
    double   emi_burst_nm;
} pg_joint_t;

typedef struct {
    double angle_enc;    /* joint encoder (drifts under encoder fault) */
    double angle_motor;  /* motor-side encoder / gear ratio (reference) */
    double vel_meas;
    double motor_torque; /* from phase current */
    double model_torque; /* inverse-dynamics expectation */
    double true_friction;
    double true_bias;
} pg_joint_meas_t;

static inline uint64_t pg_rng_next(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    *s = x;
    return x;
}

static inline double pg_rng_uniform(uint64_t *s) {
    return ((double)(pg_rng_next(s) >> 11) + 0.5) * (1.0 / 9007199254740992.0);
}

static inline double pg_rng_gauss(uint64_t *s) {
    double u1 = pg_rng_uniform(s), u2 = pg_rng_uniform(s);
    return sqrt(-2.0 * log(u1)) * cos(6.283185307179586 * u2);
}

static inline void pg_joint_init(pg_joint_t *j, uint64_t seed) {
    j->angle = 0.0; j->vel = 0.0; j->vel_meas_prev = 0.0; j->acc_est = 0.0;
    j->rng = seed ? seed : 0x9E3779B97F4A7C15ULL;
    j->fault_mode = 0; j->fault_severity = 0.0; j->fault_ticks = 0;
    j->emi_burst_nm = 0.0;
}

static inline void pg_joint_set_fault(pg_joint_t *j, uint32_t mode, double severity) {
    j->fault_mode = mode;
    j->fault_severity = (severity > 0.0) ? severity : 1.0;
    j->fault_ticks = 0;
}

/* Advance the plant by one 1 ms tick.
 * cmd_torque: torque demanded by the drive's current loop.
 * sto: power stage disabled and holding brake applied. */
static inline void pg_joint_step(pg_joint_t *j, double cmd_torque, int sto,
                                 pg_joint_meas_t *m) {
    double friction = 0.0, bias = 0.0;
    if (j->fault_mode == 2) {              /* bearing wear */
        j->fault_ticks++;
        double ramp = fmin(1.0, (double)j->fault_ticks / PG_WEAR_RAMP_MS);
        friction = PG_WEAR_MAX_NM * ramp * j->fault_severity;
    } else if (j->fault_mode == 3) {       /* encoder drift */
        j->fault_ticks++;
        double ramp = fmin(1.0, (double)j->fault_ticks / PG_DRIFT_RAMP_MS);
        bias = PG_DRIFT_MAX_RAD * ramp * j->fault_severity;
    }

    /* Field-oriented control uses the joint encoder for commutation, so an
     * encoder offset rotates the current vector and loses torque. */
    double delivered = sto ? 0.0 : cmd_torque * cos(PG_POLE_PAIRS * bias);
    double grav = PG_JOINT_GRAV_NM * sin(j->angle);

    if (sto) {
        if (fabs(j->vel) > 1e-3) {
            double brake = (j->vel > 0.0) ? -PG_BRAKE_TORQUE_NM : PG_BRAKE_TORQUE_NM;
            double nv = j->vel + ((brake - PG_JOINT_DAMPING * j->vel - grav) / PG_JOINT_INERTIA) * PG_DT_SEC;
            if ((j->vel > 0.0 && nv < 0.0) || (j->vel < 0.0 && nv > 0.0)) nv = 0.0;
            j->vel = nv;
        } else if (fabs(grav) < PG_BRAKE_TORQUE_NM) {
            j->vel = 0.0;                  /* holding brake keeps the joint still */
        }
    } else {
        double coulomb = 0.0;
        if (friction > 0.0) {
            double drive = delivered - grav;
            if (fabs(j->vel) > 1e-3) coulomb = (j->vel > 0.0) ? friction : -friction;
            else coulomb = fmax(-friction, fmin(friction, drive)); /* stiction */
        }
        double acc = (delivered - PG_JOINT_DAMPING * j->vel - grav - coulomb) / PG_JOINT_INERTIA;
        j->vel += acc * PG_DT_SEC;
    }
    j->angle += j->vel * PG_DT_SEC;
    if (j->angle > PG_ENDSTOP_RAD)  { j->angle = PG_ENDSTOP_RAD;  j->vel = 0.0; }
    if (j->angle < -PG_ENDSTOP_RAD) { j->angle = -PG_ENDSTOP_RAD; j->vel = 0.0; }

    /* Sensors */
    double q_enc = j->angle + bias + PG_NOISE_ENC * pg_rng_gauss(&j->rng);
    q_enc = floor(q_enc / PG_ENC_RES_RAD + 0.5) * PG_ENC_RES_RAD;
    double q_mot = j->angle + PG_NOISE_ENC * pg_rng_gauss(&j->rng);
    double v_meas = j->vel + PG_NOISE_VEL * pg_rng_gauss(&j->rng);
    double tau_motor = (sto ? 0.0 : cmd_torque) + PG_NOISE_TORQUE * pg_rng_gauss(&j->rng)
                     + j->emi_burst_nm * pg_rng_gauss(&j->rng);

    /* Inverse-dynamics observer on measured kinematics */
    double a_raw = (v_meas - j->vel_meas_prev) / PG_DT_SEC;
    j->vel_meas_prev = v_meas;
    j->acc_est += PG_ACC_EMA_ALPHA * (a_raw - j->acc_est);
    double tau_model = sto ? 0.0 : (PG_JOINT_INERTIA * j->acc_est + PG_JOINT_DAMPING * v_meas
                                    + PG_JOINT_GRAV_NM * sin(q_enc));

    m->angle_enc = q_enc;
    m->angle_motor = q_mot;
    m->vel_meas = v_meas;
    m->motor_torque = tau_motor;
    m->model_torque = tau_model;
    m->true_friction = friction;
    m->true_bias = bias;
}

#endif /* PG_JOINT_MODEL_H */
