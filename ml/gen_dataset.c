/*
 * Host-side dataset generator. Compiles the exact plant, control law and
 * feature extractor headers that run on QNX, so training data and runtime
 * data come from the same code.
 *
 * Output CSV (stdout), one row per 50 Hz feature frame:
 *   split,episode,kind,severity,t_ms,onset_ms,f0,f1,f2,f3,friction_nm,bias_rad,residual_nm,disc_rad
 * kind: nominal | emi (nominal + torque-sensor EMI bursts, a hard negative)
 *       | wear | drift
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pg_joint_model.h"
#include "pg_control_law.h"
#include "pg_features.h"

#define EPISODE_MS 6000

static const char *kind_name[] = { "nominal", "emi", "wear", "drift" };

static void run_episode(const char *split, int ep, int kind, uint64_t seed) {
    uint64_t r = seed * 0x9E3779B97F4A7C15ULL + 12345;
    double amp = 0.45 + 0.25 * pg_rng_uniform(&r);
    double freq = 0.15 + 0.20 * pg_rng_uniform(&r);
    double sev = 0.3 + 0.7 * pg_rng_uniform(&r);
    int onset = 1500 + (int)(2000.0 * pg_rng_uniform(&r));
    int emi_start = 1000 + (int)(3000.0 * pg_rng_uniform(&r));

    pg_joint_t j;
    pg_joint_init(&j, pg_rng_next(&r));
    pg_ctrl_law_t law = { 0.0 };
    pg_feat_state_t fs;
    pg_feat_reset(&fs);
    double cmd = 0.0;
    pg_joint_meas_t m;
    memset(&m, 0, sizeof(m));

    for (int t = 0; t < EPISODE_MS; t++) {
        if ((kind == 2 || kind == 3) && t == onset) pg_joint_set_fault(&j, kind == 2 ? 2 : 3, sev);
        j.emi_burst_nm = 0.0;
        if (kind == 1) {
            /* three 60 ms EMI bursts of 0.5..1.5 Nm rms */
            for (int b = 0; b < 3; b++) {
                int s = emi_start + b * 600;
                if (t >= s && t < s + 60) j.emi_burst_nm = 0.5 + 1.0 * sev;
            }
        }
        pg_joint_step(&j, cmd, 0, &m);
        pg_ctrl_ref_step(&law, t * 0.001, 0, 0, m.angle_enc, amp, freq);
        cmd = pg_ctrl_torque(&law, 0, m.angle_enc, m.vel_meas);

        if (t % 20 == 0) {
            float f[PG_FEAT_N];
            float res = (float)(m.motor_torque - m.model_torque);
            float disc = (float)fabs(m.angle_enc - m.angle_motor);
            pg_feat_update(&fs, res, disc, f);
            printf("%s,%d,%s,%.3f,%d,%d,%.6f,%.6f,%.6f,%.6f,%.4f,%.5f,%.4f,%.5f\n",
                   split, ep, kind_name[kind], sev, t, (kind >= 2) ? onset : -1,
                   f[0], f[1], f[2], f[3], m.true_friction, m.true_bias, res, disc);
        }
    }
}

int main(int argc, char **argv) {
    int n_train = argc > 1 ? atoi(argv[1]) : 120;  /* per kind */
    int n_test = argc > 2 ? atoi(argv[2]) : 60;
    printf("split,episode,kind,severity,t_ms,onset_ms,f0,f1,f2,f3,friction_nm,bias_rad,residual_nm,disc_rad\n");
    int ep = 0;
    for (int k = 0; k < 4; k++)
        for (int i = 0; i < n_train; i++, ep++) run_episode("train", ep, k, 1000003ULL * (uint64_t)ep + 7);
    for (int k = 0; k < 4; k++)
        for (int i = 0; i < n_test; i++, ep++) run_episode("test", ep, k, 7777777ULL * (uint64_t)ep + 99991);
    return 0;
}
