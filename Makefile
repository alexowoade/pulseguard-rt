# PulseGuard-RT — QNX SDP 8.0 build, security policy, host tools and deploy
#
#   make            build all target binaries (needs: source ~/qnx800/qnxsdp-env.sh)
#   make secpol     compile security/pulseguard.secpol
#   make ml         regenerate dataset, retrain, export include/mlp_weights.h (host only)
#   make bench      build the QNX and Linux latency benchmarks
#   make deploy     copy binaries to the target over ssh
#   make check      host-side tests (layout, trace parser, dataset, evidence hashes)
#   make docs       regenerate README results and site/ from verification/

ARCH       ?= x86_64
BUILD_DIR  := build
SSH_PORT   ?= 2222
TARGET     ?= root@127.0.0.1
REMOTE_DIR := /data/pulseguard/bin

HOST_CC    ?= gcc
HOST_CFLAGS := -std=c11 -O2 -Wall -Wextra -Iinclude

BINS := joint_hw sensor_rm safety_ctrl anomaly_sidecar supervisor fault_inject
TARGET_BINS := $(addprefix $(BUILD_DIR)/,$(BINS))
COMMON_HDRS := include/pulseguard_proto.h include/pg_common.h

.PHONY: all secpol ml bench deploy check docs clean

all: $(TARGET_BINS)

ifneq ($(filter all deploy secpol bench $(TARGET_BINS) $(BUILD_DIR)/qnx_rt_bench,$(MAKECMDGOALS)),)
ifndef QNX_TARGET
$(error QNX_TARGET is not set. Run: source ~/qnx800/qnxsdp-env.sh)
endif
endif
ifeq ($(MAKECMDGOALS),)
ifndef QNX_TARGET
$(error QNX_TARGET is not set. Run: source ~/qnx800/qnxsdp-env.sh)
endif
endif

CC      := qcc -Vgcc_nto$(ARCH)
CFLAGS  := -std=gnu11 -Wall -Wextra -Werror -O2 -g -Iinclude -D_QNX_SOURCE
LDLIBS  := -lslog2 -lm

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/joint_hw: src/joint_hw.c include/pg_joint_model.h $(COMMON_HDRS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< -o $@ $(LDLIBS)

$(BUILD_DIR)/sensor_rm: src/sensor_rm.c $(COMMON_HDRS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< -o $@ $(LDLIBS)

$(BUILD_DIR)/safety_ctrl: src/safety_ctrl.c include/pg_control_law.h $(COMMON_HDRS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< -o $@ $(LDLIBS) -lsocket

$(BUILD_DIR)/anomaly_sidecar: src/anomaly_sidecar.c include/pg_features.h include/mlp_weights.h $(COMMON_HDRS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< -o $@ $(LDLIBS)

$(BUILD_DIR)/supervisor: src/supervisor.c $(COMMON_HDRS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< -o $@ $(LDLIBS) -lsecpol

$(BUILD_DIR)/fault_inject: src/fault_inject.c $(COMMON_HDRS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< -o $@ $(LDLIBS)

# pulseguard.secpol is a fragment (it names base-system types such as
# slogger_t); it is merged with the learned base policy and compiled whole.
secpol: security/pulseguard.secpol security/learned/learned-develop.secpol
	python3 security/merge_policy.py
	secpolcompile -o security/secpol.bin security/pulseguard-image.secpol

# ---- Benchmarks ----
bench: $(BUILD_DIR)/qnx_rt_bench $(BUILD_DIR)/linux_rt_bench

$(BUILD_DIR)/qnx_rt_bench: bench/rt_bench.c | $(BUILD_DIR)
	$(CC) -std=gnu11 -Wall -Wextra -O2 -D_QNX_SOURCE $< -o $@ -lm

$(BUILD_DIR)/linux_rt_bench: bench/rt_bench.c | $(BUILD_DIR)
	$(HOST_CC) -std=gnu11 -Wall -Wextra -O2 -static $< -o $@ -lm -lpthread

# ---- Host-side ML pipeline (same C model as the target) ----
$(BUILD_DIR)/gen_dataset: ml/gen_dataset.c include/pg_joint_model.h include/pg_control_law.h include/pg_features.h | $(BUILD_DIR)
	$(HOST_CC) $(HOST_CFLAGS) $< -o $@ -lm

ml: $(BUILD_DIR)/gen_dataset
	$(BUILD_DIR)/gen_dataset > $(BUILD_DIR)/dataset.csv
	python3 ml/train_eval.py $(BUILD_DIR)/dataset.csv

check: $(BUILD_DIR)/gen_dataset
	python3 -m unittest discover -s tests -v

# Regenerate every measured number in README.md and site/ from verification/
docs:
	python3 scripts/build_docs.py

# Stage, then rename into place: rename works even while an old copy runs.
deploy: all
	ssh -p $(SSH_PORT) $(TARGET) "mkdir -p $(REMOTE_DIR)/.incoming /data/pulseguard/traces; \
	  slay -f supervisor safety_ctrl sensor_rm anomaly_sidecar joint_hw 2>/dev/null; true"
	scp -q -P $(SSH_PORT) $(TARGET_BINS) $(TARGET):$(REMOTE_DIR)/.incoming/
	ssh -p $(SSH_PORT) $(TARGET) "cd $(REMOTE_DIR) && for f in $(BINS); do mv -f .incoming/\$$f \$$f; done && ls -l $(BINS)"

clean:
	rm -rf $(BUILD_DIR)
