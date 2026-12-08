# PulseGuard-RT — QNX SDP 8.0 x86_64 Build & Deploy Makefile
ifndef QNX_TARGET
$(error QNX_TARGET is not set. Run: source ~/qnx800/qnxsdp-env.sh)
endif

CC        := qcc -Vgcc_ntox86_64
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

.PHONY: all core clean deploy

all: $(BINS)

core: $(BUILD_DIR)/sensor_rm $(BUILD_DIR)/safety_ctrl

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/sensor_rm: src/sensor_rm.c include/pulseguard_proto.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

$(BUILD_DIR)/safety_ctrl: src/safety_ctrl.c include/pulseguard_proto.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS) $(NET_LIBS)

$(BUILD_DIR)/anomaly_sidecar: src/anomaly_sidecar.c include/pulseguard_proto.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

$(BUILD_DIR)/supervisor: src/supervisor.c include/pulseguard_proto.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS) $(NET_LIBS)

$(BUILD_DIR)/fault_inject: src/fault_inject.c include/pulseguard_proto.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

deploy:
	ssh -p $(SSH_PORT) $(TARGET) "mkdir -p $(REMOTE_DIR) /data/pulseguard/traces"
	scp -P $(SSH_PORT) $(wildcard $(BUILD_DIR)/*) $(TARGET):$(REMOTE_DIR)/

clean:
	rm -rf $(BUILD_DIR)
