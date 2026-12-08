# PulseGuard-RT — QNX SDP 8.0 Multi-Arch Build, Security Policy & Deploy Makefile
ifndef QNX_TARGET
$(error QNX_TARGET is not set. Run: source ~/qnx800/qnxsdp-env.sh)
endif

ARCH      ?= x86_64
CC        := qcc -Vgcc_nto$(ARCH)
CFLAGS    := -Wall -Wextra -O2 -g -Iinclude -D_QNX_SOURCE
LDFLAGS   := -lslog2 -lm
NET_LIBS  := -lsocket

BUILD_DIR := build
SSH_PORT  ?= 2222
TARGET    ?= root@127.0.0.1
REMOTE_DIR := /data/pulseguard/bin

BINS := \
	$(BUILD_DIR)/sensor_rm \
	$(BUILD_DIR)/safety_ctrl \
	$(BUILD_DIR)/anomaly_sidecar \
	$(BUILD_DIR)/supervisor \
	$(BUILD_DIR)/fault_inject

.PHONY: all core secpol ml clean deploy

all: $(BINS)

core: $(BUILD_DIR)/sensor_rm $(BUILD_DIR)/safety_ctrl

secpol: security/pulseguard.secpol
	secpolcompile -o security/secpol.bin security/pulseguard.secpol

ml:
	python3 ml/train_export.py

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/sensor_rm: src/sensor_rm.c include/pulseguard_proto.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

$(BUILD_DIR)/safety_ctrl: src/safety_ctrl.c include/pulseguard_proto.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS) $(NET_LIBS)

$(BUILD_DIR)/anomaly_sidecar: src/anomaly_sidecar.c include/pulseguard_proto.h include/mlp_weights.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

$(BUILD_DIR)/supervisor: src/supervisor.c include/pulseguard_proto.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS) $(NET_LIBS)

$(BUILD_DIR)/fault_inject: src/fault_inject.c include/pulseguard_proto.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

deploy:
	ssh -p $(SSH_PORT) $(TARGET) "mkdir -p $(REMOTE_DIR) /data/pulseguard/traces /data/pulseguard/security"
	scp -P $(SSH_PORT) $(wildcard $(BUILD_DIR)/*) $(TARGET):$(REMOTE_DIR)/
	scp -P $(SSH_PORT) security/secpol.bin $(TARGET):/data/pulseguard/security/

clean:
	rm -rf $(BUILD_DIR)
