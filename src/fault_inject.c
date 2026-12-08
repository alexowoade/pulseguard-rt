#include "pulseguard_proto.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/mman.h>
#include <unistd.h>

static int send_sensor_fault(uint32_t mode, float severity) {
    int fd = open(PG_SENSOR_PATH, O_RDWR);
    if (fd == -1) {
        perror("open(/dev/pulseguard/sensor)");
        return EXIT_FAILURE;
    }
    pg_fault_cmd_t cmd;
    cmd.fault_mode = mode;
    cmd.severity   = severity;
    int rc = devctl(fd, PG_DCMD_INJECT_FAULT, &cmd, sizeof(cmd), NULL);
    close(fd);
    if (rc != EOK) {
        fprintf(stderr, "devctl(PG_DCMD_INJECT_FAULT) failed: %s\n", strerror(rc));
        return EXIT_FAILURE;
    }
    printf("[fault_inject] sensor fault_mode=%u severity=%.2f injected\n", mode, severity);
    return EXIT_SUCCESS;
}

static int read_shm(pg_shared_state_t *out) {
    int fd = shm_open(PG_SHM_NAME, O_RDONLY, 0);
    if (fd == -1) return -1;
    void *ptr = mmap(NULL, sizeof(pg_shared_state_t), PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    if (ptr == MAP_FAILED) return -1;
    memcpy(out, ptr, sizeof(*out));
    munmap(ptr, sizeof(*out));
    return 0;
}

static int trigger_storm(int seconds) {
    int coid = name_open(PG_SIDECAR_NAME, 0);
    if (coid == -1) {
        perror("name_open(pulseguard_sidecar)");
        return EXIT_FAILURE;
    }
    if (MsgSendPulse(coid, PG_PRIO_SIDECAR_HI, PG_PULSE_FAULT_EVENT, seconds) == -1) {
        perror("MsgSendPulse");
        name_close(coid);
        return EXIT_FAILURE;
    }
    name_close(coid);
    printf("[fault_inject] AI sidecar CPU storm=%d s triggered\n", seconds);
    return EXIT_SUCCESS;
}

static int trigger_exploit(void) {
    int coid = name_open(PG_SIDECAR_NAME, 0);
    if (coid == -1) {
        perror("name_open(pulseguard_sidecar)");
        return EXIT_FAILURE;
    }
    if (MsgSendPulse(coid, PG_PRIO_SIDECAR_HI, PG_PULSE_EXPLOIT_TEST, 1) == -1) {
        perror("MsgSendPulse");
        name_close(coid);
        return EXIT_FAILURE;
    }
    name_close(coid);
    printf("[fault_inject] Rogue AI exploit probe sent to anomaly_sidecar\n");
    return EXIT_SUCCESS;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <kill|hang|wear [sev]|drift [sev]|storm [sec]|exploit|clear|status>\n", argv[0]);
        return EXIT_FAILURE;
    }

    const char *cmd = argv[1];
    if (strcmp(cmd, "kill") == 0) {
        pg_shared_state_t st;
        if (read_shm(&st) != 0 || st.pid_sensor <= 0) {
            fprintf(stderr, "Could not read sensor_rm PID from %s\n", PG_SHM_NAME);
            return EXIT_FAILURE;
        }
        printf("[fault_inject] sending SIGKILL to sensor_rm PID %d\n", st.pid_sensor);
        if (kill((pid_t)st.pid_sensor, SIGKILL) == -1) {
            perror("kill");
            return EXIT_FAILURE;
        }
        return EXIT_SUCCESS;
    } else if (strcmp(cmd, "hang") == 0) {
        return send_sensor_fault(PG_FAULT_HANG, 1.0f);
    } else if (strcmp(cmd, "wear") == 0) {
        float sev = (argc >= 3) ? (float)atof(argv[2]) : 0.85f;
        return send_sensor_fault(PG_FAULT_BEARING_WEAR, sev);
    } else if (strcmp(cmd, "drift") == 0) {
        float sev = (argc >= 3) ? (float)atof(argv[2]) : 0.85f;
        return send_sensor_fault(PG_FAULT_ENCODER_DRIFT, sev);
    } else if (strcmp(cmd, "storm") == 0) {
        int secs = (argc >= 3) ? atoi(argv[2]) : 4;
        return trigger_storm(secs);
    } else if (strcmp(cmd, "exploit") == 0) {
        return trigger_exploit();
    } else if (strcmp(cmd, "clear") == 0) {
        (void)trigger_storm(0);
        return send_sensor_fault(PG_FAULT_NONE, 0.0f);
    } else if (strcmp(cmd, "status") == 0) {
        pg_shared_state_t st;
        if (read_shm(&st) != 0) {
            perror("read_shm");
            return EXIT_FAILURE;
        }
        printf("seq=%llu state=%u sto=%u fault=%u respawns=%u to=%llu err=%llu "
               "pids(sup=%d,ctrl=%d,drv=%d,ai=%d) ang=%.3f tau=%.2fNm ai=%.3f "
               "jit=%.1fus(max %.1fus) recov=%.2fms storm=%u blocked=%u\n",
               (unsigned long long)st.cycle_seq, st.safety_state, st.sto_active,
               st.active_fault, st.respawn_count,
               (unsigned long long)st.ipc_timeouts, (unsigned long long)st.ipc_errors,
               st.pid_supervisor, st.pid_ctrl, st.pid_sensor, st.pid_sidecar,
               st.angle_rad, st.measured_torque_nm, st.ai_anomaly_score,
               st.loop_jitter_us, st.max_jitter_us, st.last_recovery_ms,
               st.ai_storm_active, st.exploit_blocked);
        return EXIT_SUCCESS;
    }

    fprintf(stderr, "Unknown command: %s\n", cmd);
    return EXIT_FAILURE;
}
