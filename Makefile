# QIHSE Breakthroughalgo Makefile
# Phase 0.5: Quantum-Inspired Core Algorithms

CC=gcc
CXX=g++

# Prefer rustup over an older distro Rust when the user toolchain is installed.
ifneq ($(wildcard $(HOME)/.cargo/bin/rustup),)
export PATH := $(HOME)/.cargo/bin:$(PATH)
endif

PKG_CONFIG ?= pkg-config
LUAJIT_CFLAGS ?= $(shell $(PKG_CONFIG) --cflags luajit 2>/dev/null)
LUAJIT_LIBS ?= $(shell $(PKG_CONFIG) --libs luajit 2>/dev/null || printf '%s' '-lluajit-5.1')

PYTHON_INCLUDES ?= $(shell python3-config --includes 2>/dev/null || pkg-config --cflags python3 2>/dev/null || echo "-I/usr/include/python3.13")
PYTHON_LDFLAGS  ?= $(shell python3-config --ldflags --embed 2>/dev/null || python3-config --ldflags 2>/dev/null || pkg-config --libs python3 2>/dev/null || echo "-lpython3.13")

INCLUDES = -I. -I./include -I./include/network_intelligence -I./core -I./algorithms -I./backends/cpu -I./backends/npu -I./orchestration/include -I./memory/include -I./quantization/include -I./ml/include -I./sync -I./vendor/tree-sitter/lib/include $(LUAJIT_CFLAGS) -I/usr/local/include -I./vendor/liboqs/include -I./src/network_intelligence -I./persistence
QIHSE_ARCH_FLAGS ?=
CFLAGS_BASE=-std=c99 -Wall -Wextra -fopenmp-simd $(INCLUDES) -fPIC -lm -pthread -D_GNU_SOURCE -O3 $(QIHSE_ARCH_FLAGS) $(PYTHON_INCLUDES)
CXXFLAGS_BASE=-std=c++20 -Wall -Wextra -fopenmp-simd $(INCLUDES) -fPIC -lm -pthread -D_GNU_SOURCE -O3 $(QIHSE_ARCH_FLAGS)
QIHSE_CFLAGS_EXTRA?=

# ---------------------------------------------------------------------------
# CPU ISA feature flags
# ---------------------------------------------------------------------------
# Each flag defaults to auto-detect from the build host's advertised CPU flags.
# Override on the command line or environment, e.g.:
#   make QIHSE_ENABLE_AVX2=1 QIHSE_ENABLE_AVX512=0 QIHSE_ENABLE_AMX=0
#
# Cross-builds may override each flag explicitly on the make command line.
#
# Legacy hosts (R320 / E5-24xx v2, Ivy Bridge) advertise AVX only; Broadwell+
# adds AVX2+FMA; Skylake-SP+ adds AVX-512; Sapphire Rapids+ adds VNNI and AMX.
# Only the groups the host fully advertises are compiled in.

# ---- host feature helpers --------------------------------------------------
HOST_CPU_FLAGS ?= $(shell awk -F: '/^flags/{sub(/^ /, "", $$2); print $$2; exit}' /proc/cpuinfo 2>/dev/null)
cpu_has = $(if $(filter $(1),$(HOST_CPU_FLAGS)),1,0)
# An ISA is enabled only when EVERY flag its codegen needs is advertised — the
# rule AVX-512 already followed, now applied uniformly to all ISA groups, so a
# host that has (say) avx2 but not fma never gets -mavx2 -mfma.
cpu_has_all = $(if $(strip $(foreach f,$(1),$(if $(filter $(f),$(HOST_CPU_FLAGS)),,$(f)))),0,1)
HOST_CPU_VENDOR ?= $(shell awk -F: '/^vendor_id/{sub(/^ /, "", $$2); print $$2; exit}' /proc/cpuinfo 2>/dev/null)
# An ISA test may only run when the host advertises the ISA; otherwise print a
# SKIP line and succeed, so the suite reflects host capability instead of
# crashing with SIGILL on a machine that simply lacks the feature.
define skip_if_disabled
	@if [ "$(1)" != "1" ]; then echo "SKIP $(2): host CPU does not advertise the required ISA"; exit 0; fi
endef

# ---- per-ISA defaults (auto-detect unless already set in env/CLI) ----------
# Requirement groups mirror the exact flags each codegen path needs (see the
# matching CFLAGS block): the build may only emit an ISA when the whole group is
# present, and the runtime dispatcher re-checks the same features via CPUID.
# Each group's required CPU flags are declared once (REQ_*) and shared by both
# the auto-detect default and the mandatory verification below, so the two can
# never drift apart.
REQ_AVX      = avx
REQ_F16C     = avx f16c
REQ_AVX2     = avx2 fma
REQ_AVX512   = avx512f avx512dq avx512bw avx512vl fma
REQ_AVX_VNNI = avx2 avx_vnni
REQ_AMX      = amx_tile amx_int8 amx_bf16
REQ_AESNI    = aes
REQ_PCLMUL   = pclmulqdq
REQ_POPCNT   = popcnt
REQ_RDRAND   = rdrand
REQ_FSGSBASE = fsgsbase
REQ_ERMS     = erms
REQ_FMA      = fma
REQ_BMI1     = bmi1
REQ_BMI2     = bmi2
REQ_MOVBE    = movbe
REQ_RDSEED   = rdseed
REQ_ADX      = adx
REQ_RTM      = rtm
REQ_ABM      = abm

# Ordered list of every ISA group (used by check-isa and the verifier).
ISA_GROUPS := AVX F16C AVX2 AVX512 AVX_VNNI AMX AESNI PCLMUL POPCNT RDRAND \
              FSGSBASE ERMS FMA BMI1 BMI2 MOVBE RDSEED ADX RTM ABM

QIHSE_ENABLE_AVX      ?= $(call cpu_has_all,$(REQ_AVX))
QIHSE_ENABLE_F16C     ?= $(call cpu_has_all,$(REQ_F16C))
QIHSE_ENABLE_AVX2     ?= $(call cpu_has_all,$(REQ_AVX2))
QIHSE_ENABLE_AVX512   ?= $(call cpu_has_all,$(REQ_AVX512))
QIHSE_ENABLE_AVX_VNNI ?= $(call cpu_has_all,$(REQ_AVX_VNNI))
QIHSE_ENABLE_AMX      ?= $(call cpu_has_all,$(REQ_AMX))
QIHSE_ENABLE_AESNI    ?= $(call cpu_has_all,$(REQ_AESNI))
QIHSE_ENABLE_PCLMUL   ?= $(call cpu_has_all,$(REQ_PCLMUL))
QIHSE_ENABLE_POPCNT   ?= $(call cpu_has_all,$(REQ_POPCNT))
QIHSE_ENABLE_RDRAND   ?= $(call cpu_has_all,$(REQ_RDRAND))
QIHSE_ENABLE_FSGSBASE ?= $(call cpu_has_all,$(REQ_FSGSBASE))
QIHSE_ENABLE_ERMS     ?= $(call cpu_has_all,$(REQ_ERMS))
QIHSE_ENABLE_FMA      ?= $(call cpu_has_all,$(REQ_FMA))
QIHSE_ENABLE_BMI1     ?= $(call cpu_has_all,$(REQ_BMI1))
QIHSE_ENABLE_BMI2     ?= $(call cpu_has_all,$(REQ_BMI2))
QIHSE_ENABLE_MOVBE    ?= $(call cpu_has_all,$(REQ_MOVBE))
QIHSE_ENABLE_RDSEED   ?= $(call cpu_has_all,$(REQ_RDSEED))
QIHSE_ENABLE_ADX      ?= $(call cpu_has_all,$(REQ_ADX))
QIHSE_ENABLE_RTM      ?= $(call cpu_has_all,$(REQ_RTM))
QIHSE_ENABLE_ABM      ?= $(call cpu_has_all,$(REQ_ABM))

# ---- mandatory ISA verification -------------------------------------------
# Every enabled ISA must be advertised by the build host. This turns a
# cross-build SIGILL risk (e.g. `make QIHSE_ENABLE_AVX2=1` on an Ivy Bridge
# host, or deploying a binary built on a newer CPU onto an older node) into an
# immediate hard error at parse time. Cross-builds that intentionally target a
# different CPU set QIHSE_ISA_SKIP_HOST_CHECK=1.
define isa_guard
ifeq ($(QIHSE_ENABLE_$(1)),1)
ifeq ($(call cpu_has_all,$(REQ_$(1))),0)
$$(error ISA $(1) is enabled but the build host does not advertise the required flag(s): $(REQ_$(1)) — cross-build? set QIHSE_ISA_SKIP_HOST_CHECK=1)
endif
endif
endef

ifeq ($(QIHSE_ISA_SKIP_HOST_CHECK),1)
$(info QIHSE ISA verification: skipped (QIHSE_ISA_SKIP_HOST_CHECK=1))
else
$(foreach g,$(ISA_GROUPS),$(eval $(call isa_guard,$(g))))
endif

# Export the resolved ISA matrix so the check-isa recipe (and external tools)
# can report exactly what was compiled in.
export QIHSE_ENABLE_AVX QIHSE_ENABLE_F16C QIHSE_ENABLE_AVX2 QIHSE_ENABLE_AVX512 \
       QIHSE_ENABLE_AVX_VNNI QIHSE_ENABLE_AMX QIHSE_ENABLE_AESNI QIHSE_ENABLE_PCLMUL \
       QIHSE_ENABLE_POPCNT QIHSE_ENABLE_RDRAND QIHSE_ENABLE_FSGSBASE QIHSE_ENABLE_ERMS \
       QIHSE_ENABLE_FMA QIHSE_ENABLE_BMI1 QIHSE_ENABLE_BMI2 QIHSE_ENABLE_MOVBE \
       QIHSE_ENABLE_RDSEED QIHSE_ENABLE_ADX QIHSE_ENABLE_RTM QIHSE_ENABLE_ABM

.PHONY: check-isa daemons
check-isa:
	@echo "== QIHSE ISA configuration (host vendor: $(HOST_CPU_VENDOR)) =="
	@for n in $(ISA_GROUPS); do \
		eval "v=\$$QIHSE_ENABLE_$$n"; \
		printf '  %-10s = %s\n' "$$n" "$${v:-0}"; \
	done
	@echo "== (cross-builds: pass QIHSE_ISA_SKIP_HOST_CHECK=1) =="

# ---------------------------------------------------------------------------
# Security & Audit Configuration
# ---------------------------------------------------------------------------
# Webhook URL for classified-access callouts (empty = disabled).
# Set at build time: make QIHSE_AUDIT_WEBHOOK_URL="https://your.server:443/endpoint"
QIHSE_AUDIT_WEBHOOK_URL?=

CFLAGS=$(CFLAGS_BASE) $(QIHSE_CFLAGS_EXTRA)
# Optional in-process scoped AIMEM candidate addon. Regular cluster builds
# neither include KEYSTONE headers nor link against its library.
ifeq ($(QIHSE_ENABLE_AIMEM_KEYSTONE),1)
ifeq ($(strip $(QIHSE_AIMEM_KEYSTONE_INCLUDE)),)
$(error QIHSE_AIMEM_KEYSTONE_INCLUDE must name the matching KEYSTONE include directory)
endif
CFLAGS += -DQIHSE_ENABLE_AIMEM_KEYSTONE=1 -I$(QIHSE_AIMEM_KEYSTONE_INCLUDE)
endif
ifdef QIHSE_AUDIT_WEBHOOK_URL
CFLAGS += -DQIHSE_AUDIT_WEBHOOK_URL=\"$(QIHSE_AUDIT_WEBHOOK_URL)\"
endif

LDFLAGS = -L. -lqihse -ldl -lm -lpthread -luring $(PYTHON_LDFLAGS) $(LUAJIT_LIBS) -lssl -lcrypto -lbpf -lxdp -lsqlite3
TARGET_LDFLAGS = -ldl -lm -lpthread -luring $(PYTHON_LDFLAGS) $(LUAJIT_LIBS) -lssl -lcrypto -lbpf -lxdp -lsqlite3
ifeq ($(QIHSE_ENABLE_AIMEM_KEYSTONE),1)
LDFLAGS += -lonnxruntime
AIMEM_ONNX_EXEC_SOURCE :=
else
AIMEM_ONNX_EXEC_SOURCE := src/spinnaker/qihse_aimem_onnx_embedder.c
endif
VXUG_PDF_REPO?=$(CURDIR)/VXUG-Papers
VXUG_PDF?=
REFERENCE_WORKLOAD?=vxug-pdf-sample
LIB_TARGET=libqihse.so

SIFT1M_BASE_DATA=data/sift1m/sift_base.fvecs
SIFT1M_QUERY_DATA=data/sift1m/sift_query.fvecs
SIFT1M_GROUND_TRUTH=data/sift1m/sift_groundtruth.ivecs
SIFT1M_FALLBACK_WORKLOAD=sift1m-fallback
SIFT1M_FALLBACK_DIR=data/sift1m/fallback
SIFT1M_FALLBACK_ROWS=2048
SIFT1M_FALLBACK_QUERIES=128
SIFT1M_FALLBACK_DIMENSIONS=128
SIFT1M_FALLBACK_TOP_K=10
SIFT1M_CALIBRATION_SCOPE?=auto
QIHSE_TRINARY_SWEEP_ITERS?=10000
QIHSE_TRINARY_SWEEP_SEED?=
QIHSE_TRINARY_SWEEP_OUTPUT_DIR?=results/sweep10000
QIHSE_TRINARY_SWEEP_BENCH_ITERS?=1

# Use the most complete set of sources WITHOUT duplicates
# We use qihse_exports.c to fill in any missing gaps for the Python layer
SRCS_BASE = core/qihse.c sdks/python/qihse.c core/qihse_auth.c core/qihse_audit.c core/qihse_rate_limit.c core/qihse_quota.c core/qihse_workload_admission.c \
            core/qihse_principal_record.c core/qihse_auth_maintenance.c core/qihse_auth_durable.c \
            core/qihse_auth_archive.c core/qihse_auth_archive_crypto.c \
            src/broad_oak/qihse_search.c src/broad_oak/qihse_hnsw.c \
            src/bombe/qihse_math.c src/bombe/qihse_instr.c src/bombe/qihse_hetero.c \
            src/broad_oak/qihse_vector_db.c src/broad_oak/qihse_system_guard.c src/qihse_exports.c src/broad_oak/qihse_recursive_search.c \
            src/marmalade/qihse_temporal.c src/bombe/qihse_fusion.c src/spinnaker/qihse_subscription.c src/spinnaker/qihse_cluster.c src/spinnaker/qihse_lua_injector.c src/spinnaker/qihse_http_telemetry.c \
            src/spinnaker/qihse_crc16.c src/spinnaker/qihse_qkp.c src/spinnaker/qihse_cluster_slot.c src/spinnaker/qihse_cluster_numa.c src/spinnaker/qihse_cluster_migrate.c src/spinnaker/qihse_resp_cluster.c src/spinnaker/qihse_resp_engine.c src/spinnaker/qihse_resp_fts_namespace.c src/spinnaker/qihse_resp_pubsub.c src/spinnaker/qihse_cluster_bus.c src/spinnaker/qihse_cluster_failover.c src/spinnaker/qihse_cluster_scatter.c src/spinnaker/qihse_cluster_rebalance.c src/spinnaker/qihse_cluster_ownership_journal.c src/spinnaker/qihse_cluster_maintenance.c src/spinnaker/qihse_cluster_reclaim.c \
            src/spinnaker/qihse_aimem_projection_store.c src/spinnaker/qihse_task_queue.c src/spinnaker/qihse_task_worker.c src/spinnaker/qihse_task_scheduler.c src/spinnaker/qihse_ingest_guard.c src/spinnaker/qihse_bundle.c src/spinnaker/qihse_fabric_index.c src/federation/qihse_fabric_dispatch.c src/spinnaker/qihse_machine_auth.c \
            src/black_hole/qihse_kv_store.c src/black_hole/qihse_blob.c src/black_hole/qihse_export.c src/black_hole/qihse_keystone.c src/spinnaker/qihse_resp_wire.c src/spinnaker/qihse_uwp.c src/spinnaker/qihse_uwp_graph_index.c src/spinnaker/qihse_uwp_repl_pool.c src/spinnaker/qihse_uwp_sql_txn_schema.c src/spinnaker/qihse_uwp_tls.c src/spinnaker/qihse_uwp_metrics.c \
            algorithms/qihse_trinary_trie.c src/black_hole/qihse_arena.c src/frieze/qihse_fts_index.c src/frieze/qihse_document_store.c src/frieze/qihse_spatial_index.c \
            src/frieze/qihse_column_store.c src/frieze/qihse_btree.c src/frieze/qihse_hash_index.c src/frieze/qihse_index_manager.c src/marmalade/qihse_timeseries.c src/marmalade/qihse_event_stream.c src/network_intelligence/qihse_routing_persistence.c \
            src/network_intelligence/bgp_route_probe.cpp src/network_intelligence/bgp_update_decoder.cpp src/network_intelligence/rpki_rtr_probe.cpp src/network_intelligence/rdap_probe.cpp src/network_intelligence/ptr_probe.cpp src/network_intelligence/route_helper.cpp \
            src/tractable/qihse_bytecode.c src/tractable/qihse_bytecode_compiler.c src/tractable/qihse_index_scan.c src/tractable/qihse_txn.c src/tractable/qihse_mvcc.c src/tractable/qihse_wal.c src/tractable/qihse_recovery.c src/broad_oak/qihse_graph_store.c src/broad_oak/qihse_graph_ingest.c src/tractable/qihse_cypher_parser.c src/tractable/qihse_cypher_executor.c src/broad_oak/qihse_graph_algo.c src/broad_oak/qihse_graph_vector.c \
            src/spinnaker/qihse_pg_wire.c src/spinnaker/qihse_bolt.c src/spinnaker/qihse_protocol_translate.c src/spinnaker/qihse_pooler.c src/spinnaker/qihse_repl.c src/spinnaker/qihse_read_replica.c src/tractable/qihse_backup.c src/tractable/qihse_shared_backup.c src/tractable/qihse_parallel_query.c src/spinnaker/qihse_cdc.c src/spinnaker/qihse_cluster_brain.c src/spinnaker/qihse_overlay.c src/spinnaker/qihse_ai_memory.c src/controller/qihse_controller.c src/federation/qihse_federation.c src/federation/qihse_supply_chain.c src/federation/qihse_runtime_trust.c src/federation/qihse_security_audit.c src/federation/qihse_federation_sim.c src/federation/qihse_backup.c src/federation/qihse_operations.c src/federation/qihse_federation_mtls.c src/federation/qihse_federation_repl.c src/federation/qihse_federation_transport.c src/federation/qihse_federation_rejoin.c src/federation/qihse_consensus.c src/federation/qihse_consensus_snapshot_stage.c src/federation/qihse_federation_snapshot_xfer.c src/spinnaker/qihse_mongo_wire.c src/spinnaker/qihse_http_api.c src/spinnaker/qihse_metrics.c src/spinnaker/qihse_tracing.c src/spinnaker/qihse_clickhouse_http.c src/spinnaker/qihse_es_api.c src/spinnaker/qihse_influx_api.c src/tractable/qihse_compaction.c src/tractable/qihse_sql_extensions.c src/tractable/qihse_qql_parser.c qql-grammar/src/parser.c \
            vendor/tree-sitter/lib/src/lib.c src/tractable/qihse_sql_parser.c src/tractable/qihse_dist_planner.c src/tractable/qihse_join_executor.c src/tractable/qihse_aggregate_executor.c src/tractable/qihse_sort_executor.c src/tractable/qihse_window_executor.c src/tractable/qihse_table_store.c src/tractable/qihse_schema.c src/tractable/qihse_optimizer.c src/tractable/qihse_optimizer_governance.c \
     persistence/qihse_file_posix.c persistence/qihse_persist_format.c persistence/qihse_vector_store.c persistence/qihse_container.c persistence/qihse_pqc_crypto.c \
     algorithms/qihse_anchor_search.c algorithms/qihse_version.c \
     codecs/qihse_trinary_tryte_codec.c \
     quantization/src/qihse_quantization.c quantization/src/qihse_pq.c \
     core/qihse_helpers.c core/qihse_plugin.c \
     algorithms/qihse_dimensions.c algorithms/qihse_verification.c algorithms/qihse_amplification.c algorithms/qihse_superposition.c \
     backends/cpu/qihse_cpu_detect.c \
     backends/cpu/qihse_cpu_distance.c \
     backends/npu/qihse_npu_openvino.c \
     backends/gpu/cuda/qihse_cuda_backend.c \
     memory/src/qihse_memory.c memory/src/qihse_hma.c memory/src/qihse_uma.c \
     memory/src/qihse_memory_topology_probe.c memory/src/qihse_memory_planner_trace.c memory/src/qihse_memory_allocation_policy.c \
     memory/src/qihse_memory_coherence.c memory/src/qihse_memory_migration_policy.c \
     memory/src/qihse_memory_device_placement.c memory/src/qihse_memory_migration_backend.c memory/src/qihse_memory_migration_scheduler.c \
     src/networking/qihse_af_xdp.c src/broad_oak/qihse_quantum_defense.c src/broad_oak/qihse_mmdb.c \
     $(wildcard sync/*.c)

# SQLite VFS sources
SRCS_VFS = persistence/qihse_sqlite_vfs.c \
           persistence/qihse_vfs_page_cache.c \
           persistence/qihse_vfs_wal.c

SRCS_BASE += $(SRCS_VFS)
SRCS_BASE += src/black_hole/qihse_analysis_artifact.c
SRCS_BASE += src/black_hole/qihse_wal_checkpoint_journal.c
SRCS_BASE += src/tractable/qihse_sql_fts.c src/tractable/qihse_sql_row_index.c
SRCS_BASE += src/federation/qihse_consensus_blob.c
SRCS_BASE += src/federation/qihse_consensus_wire.c
SRCS_BASE += src/federation/qihse_consensus_channel.c
SRCS_BASE += src/federation/qihse_consensus_blob_channel.c
SRCS_BASE += src/federation/qihse_consensus_mesh.c
SRCS_BASE += src/federation/qihse_consensus_prefix_attestation.c
SRCS_BASE += src/federation/qihse_consensus_prefix_attestation_adapter.c
SRCS_BASE += src/federation/qihse_consensus_prefix_point_challenge.c
SRCS_BASE += src/federation/qihse_consensus_prefix_pair.c
SRCS_BASE += src/federation/qihse_consensus_prefix_pair_nonce.c
SRCS_BASE += src/federation/qihse_consensus_replay_verify.c
SRCS_BASE += src/federation/qihse_consensus_rejoin_guard.c
ifeq ($(QIHSE_ENABLE_AIMEM_KEYSTONE),1)
SRCS_BASE += src/spinnaker/qihse_aimem_onnx_embedder.c
endif

SRCS_BASE += src/black_hole/qihse_ct1_recovery_manifest.c \
    src/black_hole/qihse_ct1_node_quote.c
SRCS_BASE += src/black_hole/qihse_ct1_archive.c \
    src/black_hole/qihse_ct1_disposition.c
SRCS_BASE += src/black_hole/qihse_ct_codec.c src/spinnaker/qihse_cluster_ownership.c \
    src/spinnaker/qihse_cluster_transfer.c src/spinnaker/qihse_ct_target.c \
    src/spinnaker/qihse_cluster_range_authority.c \
    src/spinnaker/qihse_cluster_certificate_recovery.c \
    src/spinnaker/qihse_ct_group_config.c
SRCS=$(SRCS_BASE)

ifeq ($(LIB_TARGET),qihse.dll)
  SRCS := $(filter-out sdks/python/%, $(SRCS))
  SRCS := $(filter-out vendor/tree-sitter/%, $(SRCS))
  SRCS := $(filter-out src/networking/%, $(SRCS))
  SRCS := $(filter-out backends/npu/%, $(SRCS))
  SRCS := $(filter-out backends/gpu/%, $(SRCS))
  SRCS := $(filter-out src/marmalade/%, $(SRCS))
  SRCS := $(filter-out src/frieze/%, $(SRCS))
  SRCS := $(filter-out src/tractable/%, $(SRCS))
  SRCS := $(filter-out qql-grammar/src/parser.c, $(SRCS))
  
  SRCS := $(filter-out core/qihse_audit.c, $(SRCS))
  SRCS := $(filter-out src/bombe/qihse_hetero.c, $(SRCS))
  SRCS := $(filter-out src/broad_oak/qihse_quantum_defense.c, $(SRCS))
  SRCS := $(filter-out src/broad_oak/qihse_mmdb.c, $(SRCS))
  SRCS += src/windows_stubs.c
  
  LDFLAGS = -L. -lm -lpthread -lws2_32
endif


ifeq ($(QIHSE_ENABLE_AVX),1)
CFLAGS += -mavx -DQIHSE_ENABLE_AVX=1
endif

ifeq ($(QIHSE_ENABLE_F16C),1)
CFLAGS += -mf16c -DQIHSE_ENABLE_F16C=1
endif

ifeq ($(QIHSE_ENABLE_AESNI),1)
CFLAGS += -maes -DQIHSE_ENABLE_AESNI=1
endif

ifeq ($(QIHSE_ENABLE_PCLMUL),1)
CFLAGS += -mpclmul -DQIHSE_ENABLE_PCLMUL=1
endif

ifeq ($(QIHSE_ENABLE_POPCNT),1)
CFLAGS += -mpopcnt -DQIHSE_ENABLE_POPCNT=1
endif

ifeq ($(QIHSE_ENABLE_RDRAND),1)
CFLAGS += -mrdrnd -DQIHSE_ENABLE_RDRAND=1
endif

ifeq ($(QIHSE_ENABLE_FSGSBASE),1)
CFLAGS += -mfsgsbase -DQIHSE_ENABLE_FSGSBASE=1
endif

ifeq ($(QIHSE_ENABLE_ERMS),1)
CFLAGS += -DQIHSE_ENABLE_ERMS=1
endif

ifeq ($(QIHSE_ENABLE_FMA),1)
CFLAGS += -mfma -DQIHSE_ENABLE_FMA=1
endif

ifeq ($(QIHSE_ENABLE_BMI1),1)
CFLAGS += -mbmi -DQIHSE_ENABLE_BMI1=1
endif

ifeq ($(QIHSE_ENABLE_BMI2),1)
CFLAGS += -mbmi2 -DQIHSE_ENABLE_BMI2=1
endif

ifeq ($(QIHSE_ENABLE_MOVBE),1)
CFLAGS += -mmovbe -DQIHSE_ENABLE_MOVBE=1
endif

ifeq ($(QIHSE_ENABLE_RDSEED),1)
CFLAGS += -mrdseed -DQIHSE_ENABLE_RDSEED=1
endif

ifeq ($(QIHSE_ENABLE_ADX),1)
CFLAGS += -madx -DQIHSE_ENABLE_ADX=1
endif

ifeq ($(QIHSE_ENABLE_RTM),1)
CFLAGS += -mrtm -DQIHSE_ENABLE_RTM=1
endif

ifeq ($(QIHSE_ENABLE_ABM),1)
CFLAGS += -mlzcnt -DQIHSE_ENABLE_ABM=1
endif

ifeq ($(QIHSE_ENABLE_AVX2),1)
CFLAGS += -mavx2 -mfma -DQIHSE_ENABLE_AVX2=1
SRCS += backends/cpu/qihse_cpu_avx2.c
endif

ifeq ($(QIHSE_ENABLE_AVX512),1)
CFLAGS += -mavx512f -mavx512dq -mavx512bw -mavx512vl -mfma -DQIHSE_ENABLE_AVX512=1
SRCS += backends/cpu/qihse_cpu_avx512.c
endif

# AVX-VNNI: integer dot-product via 256-bit VEX-encoded vpdpbusd (Alder Lake+, Zen4+).
# Distinct from AVX-512 VNNI. Requires AVX2 to be enabled as well.
ifeq ($(QIHSE_ENABLE_AVX_VNNI),1)
ifeq ($(QIHSE_ENABLE_AVX2),1)
CFLAGS += -mavxvnni -DQIHSE_ENABLE_AVX_VNNI=1
else
$(warning QIHSE_ENABLE_AVX_VNNI=1 requires QIHSE_ENABLE_AVX2=1 -- AVX-VNNI disabled)
endif
endif

# AMX: 2D tile matrix multiply (Sapphire Rapids+). Needs kernel tile-permission prctl.
ifeq ($(QIHSE_ENABLE_AMX),1)
CFLAGS += -mamx-tile -mamx-int8 -mamx-bf16 -DQIHSE_ENABLE_AMX=1
SRCS += backends/cpu/qihse_cpu_amx.c
endif

# RFF creation/projection is owned by src/bombe/qihse_math.c. State operations
# are owned by algorithms/qihse_superposition.c. Do not link duplicate owners
# or replace mathematical operations with successful no-op exports.

.PHONY: all build build-native clean pristine workspace workspace-clean lib lib-ctypes liboqs oqs-provider persistence persistence-check test benchmark install install-host dev-setup docs redis-server redis-cluster-node cluster-daemon backup-cli test-backup-cli test-aimem-legacy-inventory test-aimem-migration-cli stress-session-delivery bench-cluster-crc test-object-acl test-cluster-slot test-cluster-numa test-resp-cluster test-resp-pubsub test-persist test-edge-persistence test-routing-persistence test-kv-read-integrity test-trinary-codec test-memory-planner test-memory-topology-probe test-memory-planner-trace test-memory-allocation-policy test-memory-coherence test-memory-migration-policy test-memory-migration test-memory-device-placement test-memory-migration-backend test-memory-migration-scheduler bench-trinary-codec bench-trinary-db-candidate bench-micro bench-trinary-search-path bench-trinary-search-sweep bench-trinary-random-sweep bench-trinary-weighted-sweep bench-trinary-magnitude-sweep bench-reference-workloads bench-reference-runner-smoke sample-vxug-pdf-workload bench-vxug-pdf-workload bench-reference-workload bench-reference-result-summary bench-sift1m-workload bench-sift1m-fallback-data calibrate-sift1m-workload validate-reference-workflow check-upstream-workflow check-upstream-workflow-strict check upstream-pr-loop test-all-isa test-vnni-bench test-vnni-only test-avx2-only test-avx512-direct test-amx-only test-direct-execution test-simple-exec test-hnsw-anchor-seeding test-column-tsdb-anchor test-neural-fts-fusion test-af-xdp-keystone-ingest test-dist-planner-hardware bench-keystone-integrated test-uwp-regression test-uwp-metrics fuzz-uwp test-replica-security test-replica-qkp test-replica-crash test-w10-aimem
.NOTPARALLEL: validate-reference-workflow

# `make` with no target must build the full project (not the first target that
# happens to be defined above, e.g. check-isa).
.DEFAULT_GOAL := all

all: check-isa liboqs oqs-provider lib server keygen federation-ca daemons machine-token backup-cli admin-cli
build: check-isa liboqs oqs-provider lib server lib-ctypes keygen daemons machine-token backup-cli

build-native:
	./scripts/build-native.sh

server: lib
	$(CC) $(CFLAGS) -o tests/qihse_server tests/qihse_server.c -L. -lqihse $(LDFLAGS)

redis-cluster-node: lib
	$(CC) $(CFLAGS) -o tests/qihse_cluster_node tests/qihse_cluster_node.c -L. -lqihse $(LDFLAGS)

redis-server: lib
	$(CC) $(CFLAGS) -o qihse-redis-server tools/qihse_redis_server.c \
	    $(AIMEM_ONNX_EXEC_SOURCE) -Iinclude -L. -lqihse -lonnxruntime \
	    -Wl,-rpath,'$$ORIGIN' -Wl,-rpath,'$$ORIGIN/lib' $(LDFLAGS)
	@echo "qihse-redis-server build successful"

backup-cli: lib
	$(CC) $(CFLAGS) -o qihse-backup tools/qihse_backup_cli.c -L. -lqihse $(LDFLAGS)
	@echo "qihse-backup build successful"

admin-cli: lib
	$(CC) $(CFLAGS) -o qihse-admin-cli tools/qihse_admin_cli.c -L. -lqihse $(LDFLAGS) \
	    -Wl,-rpath,'$$ORIGIN/../lib' -Wl,-rpath,'$$ORIGIN/..' -Wl,-rpath,'$$ORIGIN'
	@echo "qihse-admin-cli build successful"

test-backup-cli: backup-cli
	$(CC) $(CFLAGS) -o tests/test_backup_cli tests/test_backup_cli.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_backup_cli

.PHONY: test-owner-snapshot-sdk
test-owner-snapshot-sdk:
	python3 tests/test_owner_snapshot_sdk.py -v

.PHONY: test-owner-only-unit
test-owner-only-unit:
	python3 -m unittest discover -s tests -p 'test_owner_only_unit.py' -v

.PHONY: test-ops-scripts
test-ops-scripts:
	bash tests/ops/test_build_native.sh
	bash tests/ops/test_cluster_rolling_restart.sh
	python3 -m unittest discover -s tests -p 'test_ops_scripts.py' -v && python3 -m unittest discover -s tests/ops -p 'test_qkp_admin_pin_rotation.py' -v

test-serial: test-owner-snapshot-sdk test-owner-only-unit test-ops-scripts

.PHONY: test-kv-durable-batch test-kv-restore-durability test-directeye-outbox test-directeye-resp
test-kv-durable-batch: lib
	@mkdir -p build && chmod 0700 build
	$(CC) $(CFLAGS) -DQIHSE_AIMEM_DURABILITY_TEST -Wl,--export-dynamic \
	    -Wl,--wrap=fdatasync -Wl,--wrap=fflush -o tests/test_kv_durable_batch \
	    tests/test_kv_durable_batch.c src/black_hole/qihse_kv_store.c -L. -lqihse $(LDFLAGS)
	@set -e; umask 077; work=$$(mktemp -d ./build/kv-durable-batch-XXXXXX); \
	  trap 'rm -rf -- "$$work"' EXIT HUP INT TERM; \
	  QIHSE_KV_DURABLE_BATCH_DIR="$$work" LD_LIBRARY_PATH=. ./tests/test_kv_durable_batch

test-serial: test-kv-durable-batch

test-directeye-outbox: lib
	@mkdir -p build && chmod 0700 build
	$(CC) $(CFLAGS) -DQIHSE_AIMEM_DURABILITY_TEST -Wl,--export-dynamic \
	    -o tests/test_directeye_outbox tests/test_directeye_outbox.c \
	    src/black_hole/qihse_kv_store.c -L. -lqihse $(LDFLAGS)
	@umask 077; LD_LIBRARY_PATH=. ./tests/test_directeye_outbox

test-serial: test-directeye-outbox

test-directeye-resp: lib
	$(CC) $(CFLAGS) -o tests/test_directeye_resp tests/test_directeye_resp.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_directeye_resp

test-serial: test-directeye-resp

test-kv-restore-durability: lib
	@mkdir -p build && chmod 0700 build
	$(CC) $(CFLAGS) -DQIHSE_AIMEM_DURABILITY_TEST -DQIHSE_REPLICA_CRASH_TEST -Wl,--export-dynamic -o tests/test_kv_restore_durability tests/test_kv_restore_durability.c src/black_hole/qihse_kv_store.c -L. -lqihse $(LDFLAGS)
	@set -e; umask 077; work=$$(mktemp -d ./build/kv-restore-XXXXXX); \
	  trap 'rm -rf -- "$$work"' EXIT HUP INT TERM; \
	  QIHSE_KV_RESTORE_DURABILITY_DIR="$$work" LD_LIBRARY_PATH=. ./tests/test_kv_restore_durability

test-serial: test-kv-restore-durability

.PHONY: test-kv-legacy-record-state
test-kv-legacy-record-state: lib
	$(CC) $(CFLAGS) -DQIHSE_AIMEM_DURABILITY_TEST -Wl,--export-dynamic -o tests/test_kv_legacy_record_state tests/test_kv_legacy_record_state.c src/black_hole/qihse_kv_store.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_kv_legacy_record_state

test-serial: test-kv-legacy-record-state

test-serial: test-docs-api-counts
test-serial: test-audit-context-probe

.PHONY: test-auth-durable test-auth-archive test-auth-maintenance
test-auth-durable: lib
	$(CC) $(CFLAGS) -Wl,--export-dynamic -o tests/test_auth_durable tests/test_auth_durable.c $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_auth_durable

test-auth-archive: lib
	$(CC) $(CFLAGS) -o tests/test_auth_archive tests/test_auth_archive.c $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_auth_archive

test-auth-maintenance: lib redis-server admin-cli
	LD_LIBRARY_PATH=. python3 tests/test_auth_maintenance.py

test-serial: test-auth-durable test-auth-archive test-auth-maintenance

test-aimem-legacy-inventory: lib
	$(CC) $(CFLAGS) -o tests/test_aimem_legacy_inventory tests/test_aimem_legacy_inventory.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_aimem_legacy_inventory

test-aimem-migration-cli:
	python3 tests/test_aimem_migration_cli.py -v

test-aimem-onnx-embedder: lib
	$(CC) $(CFLAGS) -o tests/test_aimem_onnx_embedder tests/test_aimem_onnx_embedder.c \
	    $(AIMEM_ONNX_EXEC_SOURCE) -Iinclude -L. -lqihse -lonnxruntime $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_aimem_onnx_embedder

# Session-delivery stress: N tenants, 1-5 MB up/down each, for a time budget.
# Tune via env: QIHSE_STRESS_TENANTS QIHSE_STRESS_SECONDS QIHSE_STRESS_MIN_MB QIHSE_STRESS_MAX_MB QIHSE_STRESS_CYCLE_MS
stress-session-delivery: lib
	$(CC) $(CFLAGS) -o tests/stress_session_delivery tests/stress_session_delivery.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/stress_session_delivery

qihse-cluster-daemon: tools/qihse_cluster_daemon.c $(LIB_TARGET)
	$(CC) $(CFLAGS) -o $@ tools/qihse_cluster_daemon.c -L. -lqihse \
	    -Wl,-rpath,'$$ORIGIN/../lib' $(LDFLAGS)
	@echo "qihse-cluster-daemon build successful"

cluster-daemon: qihse-cluster-daemon

# Both long-running daemons are built and staged into bin/, the location the
# systemd units exec, so `make` never leaves a stale daemon behind a new lib.
daemons: bin/qihse-cluster-daemon bin/qihse-fan-agent

bin/qihse-cluster-daemon: qihse-cluster-daemon
	@mkdir -p bin
	@install -m 755 qihse-cluster-daemon $@
	@echo "qihse-cluster-daemon installed to bin/"

bin/qihse-fan-agent: tools/fleet/qihse-fan-agent.py
	@mkdir -p bin
	@install -m 755 tools/fleet/qihse-fan-agent.py $@
	@echo "qihse-fan-agent installed to bin/"

machine-token: lib
	$(CC) $(CFLAGS) -o qihse-machine-token tools/qihse_machine_token.c -L. -lqihse $(LDFLAGS)
	@echo "qihse-machine-token build successful"

test-auth-verifier-cache: lib
	$(CC) $(CFLAGS) -o tests/test_auth_verifier_cache tests/test_auth_verifier_cache.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_auth_verifier_cache

test-standalone-credentials: lib
	$(CC) $(CFLAGS) -o tests/test_standalone_credentials tests/test_standalone_credentials.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_standalone_credentials

test-auth-volume-limit: lib
	$(CC) $(CFLAGS) -o tests/test_auth_volume_limit tests/test_auth_volume_limit.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_auth_volume_limit

test-machine-auth: lib
	$(CC) $(CFLAGS) -o tests/test_machine_auth tests/test_machine_auth.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_machine_auth

.PHONY: test-admin-cli test-admin-protocol test-admin-protocol-sanitize test-rust-qkp-negative-bin
QIHSE_RUST_ADMIN_TARGET_DIR ?= $(CURDIR)/build/rust-qkp-admin
test-admin-protocol: lib
	$(CC) $(CFLAGS) -o tests/test_admin_protocol tests/test_admin_protocol.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_admin_protocol

test-admin-protocol-sanitize: lib
	$(CC) $(filter-out -O3,$(CFLAGS)) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -o tests/test_admin_protocol_sanitize tests/test_admin_protocol.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_admin_protocol_sanitize

test-rust-qkp-negative-bin: lib
	CARGO_TARGET_DIR="$(QIHSE_RUST_ADMIN_TARGET_DIR)" cargo build --locked --offline --manifest-path sdks/rust/Cargo.toml --features qkp-admin-auth-preview --bin qkp_admin_negative --jobs 60

test-admin-cli: admin-cli redis-server test-admin-protocol test-rust-qkp-negative-bin
	$(CC) $(CFLAGS) -o tests/test_qkp_admin tests/test_qkp_admin.c -L. -lqihse $(LDFLAGS)
	QIHSE_RUST_ADMIN_NEGATIVE_BIN="$(QIHSE_RUST_ADMIN_TARGET_DIR)/debug/qkp_admin_negative" LD_LIBRARY_PATH=. ./tests/test_qkp_admin

test-serial: test-admin-cli

test-qkp-access-negative: lib
	$(CC) $(CFLAGS) -o tests/test_qkp_access_negative tests/test_qkp_access_negative.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_qkp_access_negative

test-slot-migration-auth: lib
	$(CC) $(CFLAGS) -o tests/test_slot_migration_auth tests/test_slot_migration_auth.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_slot_migration_auth

.PHONY: test-ct1-recovery-host-auth
test-ct1-recovery-host-auth: lib
	mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -o build/test_ct1_recovery_host_auth tests/test_ct1_recovery_host_auth.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./build/test_ct1_recovery_host_auth

.PHONY: test-ct1-source-hold-resp
test-ct1-source-hold-resp: lib
	mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -o build/test_ct1_source_hold_resp tests/test_ct1_source_hold_resp.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./build/test_ct1_source_hold_resp

.PHONY: test-ct-target-epoch-fence
test-ct-target-epoch-fence: lib
	mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -o build/test_ct_target_epoch_fence tests/test_ct_target_epoch_fence.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./build/test_ct_target_epoch_fence

.PHONY: test-ct1-target-disposition
test-ct1-target-disposition: lib
	mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -DQIHSE_AIMEM_DURABILITY_TEST -Wl,--export-dynamic -o build/test_ct1_target_disposition tests/test_ct1_target_disposition.c src/black_hole/qihse_kv_store.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./build/test_ct1_target_disposition

.PHONY: test-ct1-target-disposition-resp
test-ct1-target-disposition-resp: lib
	mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -o build/test_ct1_target_disposition_resp tests/test_ct1_target_disposition_resp.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./build/test_ct1_target_disposition_resp

.PHONY: test-ct-source-floor
test-ct-source-floor: lib
	mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -DQIHSE_AIMEM_DURABILITY_TEST -Wl,--export-dynamic -o build/test_ct_source_floor tests/test_ct_source_floor.c src/black_hole/qihse_kv_store.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./build/test_ct_source_floor

.PHONY: test-ct1-source-floor-resp
test-ct1-source-floor-resp: lib
	mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -o build/test_ct1_source_floor_resp tests/test_ct1_source_floor_resp.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./build/test_ct1_source_floor_resp

test-ownership-journal: lib
	$(CC) $(CFLAGS) -o tests/test_ownership_journal tests/test_ownership_journal.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ownership_journal

.PHONY: test-ownership-abort-replay
test-ownership-abort-replay: lib
	$(CC) $(CFLAGS) -o tests/test_ownership_abort_replay tests/test_ownership_abort_replay.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ownership_abort_replay

.PHONY: test-ct-recovery-rust
test-ct-recovery-rust:
	cargo test --locked --offline --manifest-path rust/ct1-recovery/Cargo.toml

# Exact-history transport serialization, real registry authorization, and
# durable mutation/cursor recovery. Keep the fault-injected KV implementation
# local to its test executable; production library fault hooks stay disabled.
.PHONY: test-ct-codec test-ct-codec-auth test-ct-storage test-ct-storage-crash
test-ct-codec:
	$(CC) -std=c99 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE -I./include \
	    -o tests/test_ct_codec tests/test_ct_codec.c src/black_hole/qihse_ct_codec.c -lcrypto
	./tests/test_ct_codec

test-ct-codec-auth: lib
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_ct_codec_auth tests/test_ct_codec_auth.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ct_codec_auth

.PHONY: test-ct-legacy-expiry
test-ct-legacy-expiry: lib
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic \
	    -o tests/test_ct_legacy_expiry tests/test_ct_legacy_expiry.c \
	    -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ct_legacy_expiry

test-serial: test-ct-legacy-expiry

test-ct-storage: lib
	$(CC) $(CFLAGS) -UNDEBUG -DQIHSE_CT_STORAGE_FLOOR_TEST -DQIHSE_AIMEM_DURABILITY_TEST -Wl,--export-dynamic -o tests/test_ct_storage tests/test_ct_storage.c src/black_hole/qihse_kv_store.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ct_storage

.PHONY: test-ct-replication-lanes
test-ct-replication-lanes: lib
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_kv_ct_replication_lanes tests/test_kv_ct_replication_lanes.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_kv_ct_replication_lanes

test-serial: test-ct-replication-lanes

.PHONY: test-ct-lane-baseline test-ct-lane-log test-ct-lane-transfer test-ct-lane-lifecycle
test-ct-lane-lifecycle: lib
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_ct_lane_lifecycle tests/test_ct_lane_lifecycle.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ct_lane_lifecycle

test-ct-lane-baseline: lib
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_ct_lane_baseline tests/test_ct_lane_baseline.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ct_lane_baseline

# The executable owns a fault-enabled KV implementation; production shared
# objects never expose the crash-injection environment switches. Fixture-only
# rename/fsync interposers witness durable ACK publication before sidecar GC.
test-ct-lane-log: lib
	$(CC) $(CFLAGS) -UNDEBUG -DQIHSE_AIMEM_DURABILITY_TEST -Wl,--export-dynamic \
	    -o tests/test_ct_lane_log tests/test_ct_lane_log.c src/black_hole/qihse_kv_store.c \
	    -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ct_lane_log

.PHONY: test-ct-lane-log-sanitize
test-ct-lane-log-sanitize: lib
	mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=undefined -DQIHSE_AIMEM_DURABILITY_TEST -Wl,--export-dynamic -o build/test_ct_lane_log_sanitize tests/test_ct_lane_log.c src/black_hole/qihse_kv_store.c -L. -lqihse $(LDFLAGS)
	ASAN_OPTIONS=abort_on_error=1:detect_leaks=1 LD_LIBRARY_PATH=. ./build/test_ct_lane_log_sanitize

test-ct-lane-transfer: lib
	$(CC) $(CFLAGS) -UNDEBUG -DQIHSE_AIMEM_DURABILITY_TEST -Wl,--export-dynamic \
	    -o tests/test_ct_lane_transfer tests/test_ct_lane_transfer.c \
	    src/black_hole/qihse_kv_store.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ct_lane_transfer

test-serial: test-ct-lane-baseline test-ct-lane-log test-ct-lane-transfer test-ct-lane-lifecycle

.PHONY: test-cluster-range-authority
test-cluster-range-authority: lib
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic \
	    -o tests/test_cluster_range_authority tests/test_cluster_range_authority.c \
	    src/spinnaker/qihse_cluster_range_authority.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_cluster_range_authority

test-serial: test-cluster-range-authority

.PHONY: test-cluster-certificate-recovery
test-cluster-certificate-recovery: lib
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic \
	    -o tests/test_cluster_certificate_recovery tests/test_cluster_certificate_recovery.c \
	    src/spinnaker/qihse_cluster_certificate_recovery.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_cluster_certificate_recovery

test-serial: test-cluster-certificate-recovery

.PHONY: test-ct-range-export-tenant
test-ct-range-export-tenant: lib
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_ct_range_export_tenant tests/test_ct_range_export_tenant.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ct_range_export_tenant

test-serial: test-ct-range-export-tenant

test-ct-storage-crash: lib
	$(CC) $(CFLAGS) -UNDEBUG -DQIHSE_AIMEM_DURABILITY_TEST -Wl,--export-dynamic \
	    -o tests/test_ct_storage_crash tests/test_ct_storage.c src/black_hole/qihse_kv_store.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ct_storage_crash

test-serial: test-ct-codec test-ct-codec-auth test-ct-storage test-ct-storage-crash

.PHONY: test-ct-transport-protocol test-ct-transport-daemon
test-ct-transport-protocol: lib
	@mkdir -p build
	$(CC) $(CFLAGS) -I./persistence -UNDEBUG -o tests/test_ct_transport_protocol tests/test_ct_transport_protocol.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ct_transport_protocol

test-ct-transport-daemon: cluster-daemon keygen
	LD_LIBRARY_PATH=. python3 tests/test_ct_transfer.py
	@echo "CT1 real-daemon replication tests passed"

.PHONY: test-ct-slot-transfer
test-ct-slot-transfer: cluster-daemon keygen
	LD_LIBRARY_PATH=. python3 tests/test_ct_slot_transfer.py

test-serial: test-ct-transport-protocol test-ct-transport-daemon test-ct-slot-transfer

.PHONY: test-backup-merge test-backup-owner-data test-kv-wal-replay-apply-failure test-brain-ct-pending
test-backup-merge: lib
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_backup_merge tests/test_backup_merge.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_backup_merge

test-backup-owner-data: lib
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_backup_owner_data tests/test_backup_owner_data.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_backup_owner_data

test-kv-wal-replay-apply-failure: lib
	$(CC) $(CFLAGS) -UNDEBUG -DQIHSE_AIMEM_DURABILITY_TEST -Wl,--export-dynamic -o tests/test_kv_wal_replay_apply_failure tests/test_kv_wal_replay_apply_failure.c src/black_hole/qihse_kv_store.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_kv_wal_replay_apply_failure

test-brain-ct-pending: lib
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_brain_ct_pending tests/test_brain_ct_pending.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_brain_ct_pending

test-serial: test-backup-merge test-backup-owner-data test-kv-wal-replay-apply-failure test-brain-ct-pending

.PHONY: test-ct-brain-balance
test-ct-brain-balance: cluster-daemon keygen
	LD_LIBRARY_PATH=. python3 tests/ct_brain_drill.py

test-serial: test-ct-brain-balance

.PHONY: test-ct-group-claim
test-ct-group-claim: lib
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_ct_group_claim tests/test_ct_group_claim.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ct_group_claim

test-serial: test-ct-group-claim

.PHONY: test-ownership-lane-transfer
test-ownership-lane-transfer: lib
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_ownership_lane_transfer tests/test_ownership_lane_transfer.c src/spinnaker/qihse_cluster_ownership.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ownership_lane_transfer

test-serial: test-ownership-lane-transfer

.PHONY: test-ownership-lane-abort
test-ownership-lane-abort: lib
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic -o tests/test_ownership_lane_abort tests/test_ownership_lane_abort.c src/spinnaker/qihse_cluster_ownership.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ownership_lane_abort

.PHONY: test-ownership-lane-abort-sanitize
test-ownership-lane-abort-sanitize: lib
	mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=undefined -Wl,--export-dynamic -o build/test_ownership_lane_abort_sanitize tests/test_ownership_lane_abort.c src/spinnaker/qihse_cluster_ownership.c src/black_hole/qihse_kv_store.c -L. -lqihse $(LDFLAGS)
	ASAN_OPTIONS=abort_on_error=1:detect_leaks=1 LD_LIBRARY_PATH=. ./build/test_ownership_lane_abort_sanitize

test-serial: test-ownership-lane-abort

.PHONY: test-ownership-staging-discovery test-ownership-staging-discovery-sanitize
test-ownership-staging-discovery: lib
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic -o tests/test_ownership_staging_discovery tests/test_ownership_staging_discovery.c src/spinnaker/qihse_cluster_ownership.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ownership_staging_discovery

test-ownership-staging-discovery-sanitize: lib
	mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=undefined -Wl,--export-dynamic -o build/test_ownership_staging_discovery_sanitize tests/test_ownership_staging_discovery.c src/spinnaker/qihse_cluster_ownership.c src/black_hole/qihse_kv_store.c -L. -lqihse $(LDFLAGS)
	ASAN_OPTIONS=abort_on_error=1:detect_leaks=1 LD_LIBRARY_PATH=. ./build/test_ownership_staging_discovery_sanitize

test-serial: test-ownership-staging-discovery

.PHONY: test-ct-lane-promotion-recovery test-ct-group-failover-tick test-ct-multigroup-promotion
test-ct-lane-promotion-recovery: lib
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic -o tests/test_ct_lane_promotion_recovery tests/test_ct_lane_promotion_recovery.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ct_lane_promotion_recovery

test-ct-group-failover-tick: lib
	$(CC) $(CFLAGS) -UNDEBUG -ffunction-sections -fdata-sections -Wl,--gc-sections -Wl,--export-dynamic \
	    -Wl,--wrap=qihse_cluster_failover_promote_lane -o tests/test_ct_group_failover_tick tests/test_ct_group_failover_tick.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ct_group_failover_tick

test-ct-multigroup-promotion: cluster-daemon keygen
	python3 tests/ct_fixture_ports_test.py
	LD_LIBRARY_PATH=. python3 tests/ct_multigroup_promotion_drill.py

test-serial: test-ct-lane-promotion-recovery test-ct-group-failover-tick test-ct-multigroup-promotion

.PHONY: test-ct-group-config test-ct-lane-commands test-ct-multigroup test-ct-group-admission-recovery test-ct-empty-group-recovery
test-ct-group-admission-recovery: cluster-daemon keygen
	LD_LIBRARY_PATH=. python3 tests/ct_group_admission_recovery_drill.py

test-ct-empty-group-recovery: cluster-daemon keygen
	LD_LIBRARY_PATH=. python3 tests/ct_empty_group_recovery_drill.py
test-ct-group-config:
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_ct_group_config \
	    tests/test_ct_group_config.c src/spinnaker/qihse_ct_group_config.c
	./tests/test_ct_group_config

test-ct-lane-commands: lib
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_ct_lane_commands tests/test_ct_lane_commands.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ct_lane_commands

test-ct-multigroup: cluster-daemon keygen
	LD_LIBRARY_PATH=. python3 tests/ct_multigroup_drill.py

# CI may invoke the bounded three-daemon OPS.3 slice without the full suite.
.PHONY: test-ops3-disposable-cluster
test-ops3-disposable-cluster: test-qkp-access-negative test-ct-multigroup

test-serial: test-ct-group-config test-ct-lane-commands test-ct-multigroup test-ct-group-admission-recovery test-ct-empty-group-recovery

.PHONY: test-consensus-authority-forward test-consensus-authority-auth
test-consensus-authority-forward: lib
	$(CC) $(CFLAGS) -I./persistence -UNDEBUG -DQIHSE_CONSENSUS_MESH_TESTING \
	    -o tests/test_consensus_mesh_forward tests/test_consensus_mesh_forward.c \
	    src/federation/qihse_consensus_mesh.c src/federation/qihse_consensus.c \
	    src/federation/qihse_consensus_blob.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_consensus_mesh_forward

test-consensus-authority-auth: lib
	$(CC) $(CFLAGS) -I./persistence -UNDEBUG -o tests/test_consensus_authority_auth \
	    tests/test_consensus_authority_auth.c src/federation/qihse_consensus.c \
	    src/federation/qihse_consensus_blob.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_consensus_authority_auth

test-serial: test-consensus-authority-forward test-consensus-authority-auth

.PHONY: test-cluster-transfer
test-cluster-transfer:
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_cluster_transfer tests/test_cluster_transfer.c src/spinnaker/qihse_cluster_transfer.c $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_cluster_transfer

test-serial: test-cluster-transfer

.PHONY: test-ct-transfer-storage
test-ct-transfer-storage: lib
	@mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_ct_transfer_storage tests/test_ct_transfer_storage.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ct_transfer_storage

test-serial: test-ct-transfer-storage

.PHONY: test-ct-transfer-large
test-ct-transfer-large: lib
	@mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -DQIHSE_AIMEM_DURABILITY_TEST -Wl,--export-dynamic \
	    -o tests/test_ct_transfer_large tests/test_ct_transfer_storage.c \
	    src/black_hole/qihse_kv_store.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ct_transfer_large --large

test-serial: test-ct-transfer-large

.PHONY: test-ct2-image-bounds
test-ct2-image-bounds: lib
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic \
	    -o tests/test_ct2_image_bounds tests/test_ct2_image_bounds.c \
	    -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ct2_image_bounds

test-serial: test-ct2-image-bounds

.PHONY: test-ct-target
test-ct-target:
	$(CC) $(CFLAGS) -std=c11 -UNDEBUG -o tests/test_ct_target tests/test_ct_target.c src/spinnaker/qihse_ct_target.c $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ct_target

test-serial: test-ct-target

test-audit-rotation: lib
	$(CC) $(CFLAGS) -o tests/test_audit_rotation tests/test_audit_rotation.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_audit_rotation

redis-cluster-bootstrap: lib
	$(CC) $(CFLAGS) -o tests/qihse_cluster_bootstrap tests/qihse_cluster_bootstrap.c -L. -lqihse $(LDFLAGS)

keygen: persistence/qihse_pqc_crypto.c persistence/qihse_pqc_crypto.h tools/qihse_keygen.c backends/cpu/qihse_cpu_detect.c backends/cpu/qihse_cpu_detect.h
	@echo "Building qihse_keygen..."
	$(CC) -std=c99 -Wall -Wextra -O2 -fPIC \
	    -DQIHSE_KEY_DIR='""' \
	    -I. -I./persistence -I./include -I./backends/cpu \
	    -o qihse_keygen \
	    tools/qihse_keygen.c \
	    persistence/qihse_pqc_crypto.c \
	    backends/cpu/qihse_cpu_detect.c \
	    -lssl -lcrypto -lpthread
	@echo "qihse_keygen build successful"
	@echo "  Usage: ./qihse_keygen [output-dir]  (default: /opt/qihse/keys)"

# Out-of-process federation CA provisioning.  Deliberately NOT part of
# SRCS_BASE/libqihse.so: a CA-minting primitive must not live inside the
# server process; it is compiled only into this tool and its test.
federation-ca: lib
	$(CC) $(CFLAGS) -o qihse-federation-ca tools/qihse_federation_ca.c \
	    src/federation/qihse_ca_provision.c -L. -lqihse $(LDFLAGS)
	@echo "qihse-federation-ca build successful"
	@echo "  Usage: ./qihse-federation-ca <init-ca|issue-node|revoke|verify> ..."

xdp-kern: src/networking/qihse_xdp_kern.c
	@echo "Building eBPF XDP kernel object..."
	clang -O2 -target bpf \
	    -I/usr/include \
	    -I/usr/include/x86_64-linux-gnu \
	    -D__TARGET_ARCH_x86 \
	    -c src/networking/qihse_xdp_kern.c \
	    -o src/networking/qihse_xdp.o
	@echo "qihse_xdp.o build successful"

QIHSE_DEPS_PREFIX ?= /usr/local

lib: liboqs oqs-provider $(LIB_TARGET)

# ---------------------------------------------------------------------------
# liboqs — post-quantum cryptography library (submodule)
# ---------------------------------------------------------------------------
liboqs:
	@if { [ -s $(QIHSE_DEPS_PREFIX)/lib/liboqs.so ] && ldd -r $(QIHSE_DEPS_PREFIX)/lib/liboqs.so >/dev/null 2>&1 && [ -s $(QIHSE_DEPS_PREFIX)/lib/cmake/liboqs/liboqsConfig.cmake ]; } || { [ -s vendor/liboqs/build/lib/liboqs.so ] && ldd -r vendor/liboqs/build/lib/liboqs.so >/dev/null 2>&1 && find vendor/liboqs/build -type f -name liboqsConfig.cmake -size +0c -print -quit | grep -q .; }; then \
		echo "liboqs package ready."; \
	else \
		if [ ! -f vendor/liboqs/CMakeLists.txt ]; then \
			echo "Initializing liboqs submodule..."; \
			git submodule update --init --recursive vendor/liboqs; \
		fi; \
		echo "Building liboqs..."; \
		cd vendor/liboqs && mkdir -p build && cd build && \
		cmake -GNinja -DCMAKE_INSTALL_PREFIX=$(QIHSE_DEPS_PREFIX) -DBUILD_SHARED_LIBS=ON .. 2>&1 && \
		ninja 2>&1 && \
		test -s lib/liboqs.so && ldd -r lib/liboqs.so >/dev/null 2>&1 && \
		find . -name liboqsConfig.cmake -type f -print -quit | grep -q . && \
		ninja install 2>&1 && \
		test -s $(QIHSE_DEPS_PREFIX)/lib/liboqs.so && \
		test -s $(QIHSE_DEPS_PREFIX)/lib/cmake/liboqs/liboqsConfig.cmake && \
		echo "liboqs build and install successful"; \
	fi

# ---------------------------------------------------------------------------
# oqs-provider — OpenSSL 3.x provider bridging liboqs PQC algorithms
# ---------------------------------------------------------------------------
oqs-provider: liboqs
	@# Accept a provider already available through OpenSSL's configured search path.
	@if openssl list -providers -provider oqsprovider >/dev/null 2>&1 || { [ -s $(QIHSE_DEPS_PREFIX)/lib/ossl-modules/oqsprovider.so ] && OPENSSL_MODULES=$(QIHSE_DEPS_PREFIX)/lib/ossl-modules openssl list -providers -provider-path $(QIHSE_DEPS_PREFIX)/lib/ossl-modules -provider oqsprovider 2>/dev/null | grep -q oqsprovider; } || { [ -s vendor/oqs-provider/build/lib/oqsprovider.so ] && OPENSSL_MODULES=$(CURDIR)/vendor/oqs-provider/build/lib openssl list -providers -provider-path $(CURDIR)/vendor/oqs-provider/build/lib -provider oqsprovider 2>/dev/null | grep -q oqsprovider; }; then \
		echo "oqs-provider usable."; \
	else \
		if [ ! -f vendor/oqs-provider/CMakeLists.txt ]; then \
			echo "Initializing oqs-provider submodule..."; \
			git submodule update --init --recursive vendor/oqs-provider; \
		fi; \
		echo "Building oqs-provider..."; \
		cd vendor/oqs-provider && mkdir -p build && cd build && \
		cmake -GNinja -DCMAKE_INSTALL_PREFIX=$(QIHSE_DEPS_PREFIX) \
			-DOPENSSL_ROOT_DIR=/usr \
			-DOPENSSL_INCLUDE_DIR=/usr/include \
			-DOPENSSL_CRYPTO_LIBRARY=/usr/lib/x86_64-linux-gnu/libcrypto.so \
			-DOPENSSL_SSL_LIBRARY=/usr/lib/x86_64-linux-gnu/libssl.so \
			-Dliboqs_DIR=$(if $(wildcard $(QIHSE_DEPS_PREFIX)/lib/cmake/liboqs/liboqsConfig.cmake),$(QIHSE_DEPS_PREFIX)/lib/cmake/liboqs,$(CURDIR)/vendor/liboqs/build) .. 2>&1 && \
		ninja 2>&1 && \
		test -s lib/oqsprovider.so && \
		ninja install 2>&1 && \
		test -s $(QIHSE_DEPS_PREFIX)/lib/ossl-modules/oqsprovider.so && \
		OPENSSL_MODULES=$(QIHSE_DEPS_PREFIX)/lib/ossl-modules openssl list -providers -provider oqsprovider 2>/dev/null | grep -q oqsprovider && \
		echo "oqs-provider build, install, and load successful"; \
	fi

CSRCS = $(filter %.c, $(SRCS))
CXXSRCS = $(filter %.cpp, $(SRCS))
COBJS = $(CSRCS:.c=.o)
CXXOBJS = $(CXXSRCS:.cpp=.o)
OBJS = $(COBJS) $(CXXOBJS)

# Tree-sitter ships the Unicode headers its amalgamated source includes.
vendor/tree-sitter/lib/src/lib.o: CFLAGS += -I./vendor/tree-sitter/lib/src

# Header dependency tracking. Without this a change to a struct in a header
# leaves every .o that included it compiled against the OLD layout while the
# rest of the tree is rebuilt against the new one, and the link succeeds: the
# mismatch shows up as memory corruption far from the edit. That is exactly
# what happened when qihse_cluster_node_t gained fields — the brain test
# failed until `make clean`, and nothing in the build said why.
#
# -MMD -MP emits a .d per object listing the headers it actually included,
# and -include pulls them in so make knows to rebuild. The generated .d files
# are build artifacts and are gitignored with the rest of the objects.
%.o: %.c
	$(CC) $(CFLAGS) -MMD -MP -c $< -o $@

%.o: %.cpp
	$(CXX) $(CXXFLAGS_BASE) -MMD -MP -c $< -o $@

-include $(OBJS:.o=.d)

# `make` does not otherwise notice a change in CFLAGS. Keep the two optional
# AIMEM modes from reusing one another's qihse_ai_memory.o (and accidentally
# leaving unresolved ONNX symbols in a default cluster build).
AIMEM_BUILD_MODE := $(if $(filter 1,$(QIHSE_ENABLE_AIMEM_KEYSTONE)),enabled,disabled)
AIMEM_MODE_STAMP := build/.aimem-mode-$(AIMEM_BUILD_MODE)
AIMEM_OTHER_STAMP := build/.aimem-mode-$(if $(filter enabled,$(AIMEM_BUILD_MODE)),disabled,enabled)
$(AIMEM_MODE_STAMP):
	@mkdir -p build
	@rm -f $(AIMEM_OTHER_STAMP)
	@touch $@
src/spinnaker/qihse_ai_memory.o: $(AIMEM_MODE_STAMP)

$(LIB_TARGET): $(OBJS)
	@echo "Building $(LIB_TARGET)..."
	$(CXX) -shared -fPIC -o $(LIB_TARGET) $(OBJS) $(filter-out -lqihse,$(LDFLAGS)) -lsqlite3
	@echo "$(LIB_TARGET) build successful"

# ctypes uses the canonical library, including the native Python entry points.
lib-ctypes: lib

persistence: test-persist
persistence-check: test-persist

test-graph: lib
	$(CC) $(CFLAGS) -o tests/test_graph tests/test_graph.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_graph

test-graph-vector: lib
	$(CC) $(CFLAGS) -o tests/test_graph_vector tests/test_graph_vector.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_graph_vector

.PHONY: test-vfs-recovery-repairs
test-vfs-recovery-repairs: lib
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_vfs_recovery_repairs tests/test_vfs_recovery_repairs.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_vfs_recovery_repairs

test-serial: test-vfs-recovery-repairs

test-zen-epyc-simd: lib
ifeq ($(filter AMD,$(HOST_CPU_VENDOR)),AMD)
	$(CC) $(CFLAGS) -o tests/test_zen_epyc_simd tests/test_zen_epyc_simd.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_zen_epyc_simd
else
	@echo "SKIP test-zen-epyc-simd: host CPU is not AMD Zen/EPYC"
endif

test-resp-hybrid: lib
	$(CC) $(CFLAGS) -o tests/test_resp_hybrid tests/test_resp_hybrid.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_resp_hybrid

.PHONY: test-vector-tenant-isolation
test-vector-tenant-isolation: lib
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_vector_tenant_isolation tests/test_vector_tenant_isolation.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_vector_tenant_isolation

test-serial: test-vector-tenant-isolation

.PHONY: test-core-search-regressions test-core-math-regressions test-runtime-math-regressions test-vector-candidate-rerank
test-core-search-regressions:
	bash scripts/run-core-search-regressions.sh

test-core-math-regressions:
	sh scripts/test_core_math_regressions.sh

test-runtime-math-regressions:
	bash scripts/run-runtime-math-regressions.sh

test-vector-candidate-rerank: lib
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_vector_candidate_rerank tests/test_vector_candidate_rerank.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_vector_candidate_rerank

test-serial: test-core-search-regressions test-core-math-regressions test-runtime-math-regressions test-vector-candidate-rerank

.PHONY: test-core-methodologies test-rff-maps bench-core-methods
test-core-methodologies:
	bash scripts/run-core-methodology-regressions.sh

test-rff-maps:
	bash scripts/run-rff-map-regressions.sh

bench-core-methods:
	bash scripts/run-core-methods-bench.sh $(BENCH_ARGS)

test-serial: test-core-methodologies test-rff-maps

.PHONY: test-container-lifecycle test-http-lifecycle test-cluster-bus-bind

test-container-lifecycle: lib
	@mkdir -p build && chmod 0700 build
	$(CC) $(CFLAGS) -o tests/test_container_lifecycle tests/test_container_lifecycle.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_container_lifecycle

test-http-lifecycle: lib
	@mkdir -p build && chmod 0700 build
	$(CC) $(CFLAGS) -o build/test_http_lifecycle tests/test_http_lifecycle.c -pthread -L. -lqihse -lcrypto $(LDFLAGS)
	LD_LIBRARY_PATH=. ./build/test_http_lifecycle

test-cluster-bus-bind:
	@mkdir -p build && chmod 0700 build
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -o build/test_cluster_bus_bind tests/test_cluster_bus_bind.c src/spinnaker/qihse_cluster_slot.c src/spinnaker/qihse_cluster_maintenance.c -Wl,--gc-sections -L. -lqihse -pthread -lcrypto
	LD_LIBRARY_PATH=".$${LD_LIBRARY_PATH:+:$$LD_LIBRARY_PATH}" ./build/test_cluster_bus_bind

test-serial: test-container-lifecycle test-http-lifecycle test-cluster-bus-bind

test-container-flush-locking: lib
	@mkdir -p build && chmod 0700 build
	$(CC) $(CFLAGS) -o tests/test_container_flush_locking tests/test_container_flush_locking.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_container_flush_locking

test-rate-limit-fail-closed: lib
	$(CC) $(CFLAGS) -o tests/test_rate_limit_fail_closed tests/test_rate_limit_fail_closed.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_rate_limit_fail_closed

test-container-key-gate: lib
	@mkdir -p build && chmod 0700 build
	$(CC) $(CFLAGS) -o tests/test_container_key_gate tests/test_container_key_gate.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_container_key_gate

test-http-adapters: lib
	$(CC) $(CFLAGS) -o tests/test_http_adapters tests/test_http_adapters.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_http_adapters

# Rust authenticated HTTP transport against the real principal-bound loopback
# Influx SELECT server (real TSDB + auth principals). Uses an isolated Cargo
# target directory so concurrent workers cannot corrupt the shared target.
RUST_HTTP_TARGET_DIR ?= $(CURDIR)/build/rust-http-parity
RUST_CARGO ?= cargo
.PHONY: test-rust-http-influx-bin test-rust-http-influx
test-rust-http-influx-bin:
	CARGO_TARGET_DIR=$(RUST_HTTP_TARGET_DIR) $(RUST_CARGO) build --locked --offline --manifest-path sdks/rust/Cargo.toml --bin http_influx_negative --jobs 60

test-rust-http-influx: lib test-rust-http-influx-bin
	$(CC) $(CFLAGS) -o tests/test_rust_http_influx tests/test_rust_http_influx.c -L. -lqihse $(LDFLAGS)
	QIHSE_RUST_HTTP_NEGATIVE_BIN=$(RUST_HTTP_TARGET_DIR)/debug/http_influx_negative LD_LIBRARY_PATH=. ./tests/test_rust_http_influx

test-object-acl: lib
	$(CC) $(CFLAGS) -o tests/test_object_acl tests/test_object_acl.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_object_acl

test-auth-privilege-boundary: lib
	mkdir -p build && chmod 0700 build
	$(CC) $(CFLAGS) -o tests/test_auth_privilege_boundary tests/test_auth_privilege_boundary.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_auth_privilege_boundary

test-aggregate-hardened: lib
	$(CC) $(CFLAGS) -o tests/test_aggregate_hardened tests/test_aggregate_hardened.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_aggregate_hardened

test-fabric-index: lib
	$(CC) $(CFLAGS) -o tests/test_fabric_index tests/test_fabric_index.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_fabric_index

test-cluster-brain: lib
	$(CC) $(CFLAGS) -o tests/test_cluster_brain tests/test_cluster_brain.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_cluster_brain

test-brain-incidents: lib
	$(CC) $(CFLAGS) -o tests/test_brain_incidents tests/test_brain_incidents.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_brain_incidents

test-brain-actuate: lib
	$(CC) $(CFLAGS) -o tests/test_brain_actuate tests/test_brain_actuate.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_brain_actuate

test-brain-rebalance: lib
	$(CC) $(CFLAGS) -o tests/test_brain_rebalance tests/test_brain_rebalance.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_brain_rebalance

test-brain-fed-journal: lib
	$(CC) $(CFLAGS) -o tests/test_brain_fed_journal tests/test_brain_fed_journal.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_brain_fed_journal

test-federation-f0: lib
	$(CC) $(CFLAGS) -o tests/test_federation_f0 tests/test_federation_f0.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_federation_f0

test-federation-f1: lib
	$(CC) $(CFLAGS) -o tests/test_federation_f1 tests/test_federation_f1.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_federation_f1

test-federation-f2: lib
	$(CC) $(CFLAGS) -o tests/test_federation_f2 tests/test_federation_f2.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_federation_f2

test-federation-f3: lib
	$(CC) $(CFLAGS) -o tests/test_federation_f3 tests/test_federation_f3.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_federation_f3

test-federation-f4: lib
	$(CC) $(CFLAGS) -o tests/test_federation_f4 tests/test_federation_f4.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_federation_f4

test-lease-liveness: lib
	$(CC) $(CFLAGS) -o tests/test_lease_liveness tests/test_lease_liveness.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_lease_liveness

test-federation-f5: lib
	$(CC) $(CFLAGS) -o tests/test_federation_f5 tests/test_federation_f5.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_federation_f5

test-federation-f6: lib
	$(CC) $(CFLAGS) -o tests/test_federation_f6 tests/test_federation_f6.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_federation_f6

test-federation-f7: lib
	$(CC) $(CFLAGS) -o tests/test_federation_f7 tests/test_federation_f7.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_federation_f7

test-federation-f8: lib
	$(CC) $(CFLAGS) -o tests/test_federation_f8 tests/test_federation_f8.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_federation_f8

test-federation-f8-ops: lib
	$(CC) $(CFLAGS) -o tests/test_federation_f8_ops tests/test_federation_f8_ops.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_federation_f8_ops

test-federation-fuzz: lib
	$(CC) $(CFLAGS) -o tests/test_federation_fuzz tests/test_federation_fuzz.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_federation_fuzz

test-federation-bus-trust: lib
	$(CC) $(CFLAGS) -o tests/test_federation_bus_trust tests/test_federation_bus_trust.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_federation_bus_trust

test-bus-signed-ops: lib
	$(CC) $(CFLAGS) -o tests/test_bus_signed_ops tests/test_bus_signed_ops.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_bus_signed_ops

# W6: operator browser.  Unit checks (slots/actions/WebAuthn RP, no
# server needed) and the invariant-3 negative-authorization test (C
# fixture node + bridge HTTP asserts; python-fido2 + pyca/cryptography
# required, see docs/tools.json).
# W7: chunked, resumable snapshot transfer over the replication transport.
# Compiles the module alongside the test (test-consensus pattern), so the
# target does not depend on the shared-lib link being current.
# W7 item 3: KEYSTONE live-ingestion contract + F2 journal tombstones.
test-federation-ingest: lib
	$(CC) $(CFLAGS) -o tests/test_federation_ingest tests/test_federation_ingest.c src/federation/qihse_federation_ingest.c src/federation/qihse_federation.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_federation_ingest

test-snapshot-xfer: lib
	$(CC) $(CFLAGS) -o tests/test_snapshot_xfer tests/test_snapshot_xfer.c src/federation/qihse_federation_snapshot_xfer.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_snapshot_xfer

test-browser-unit:
	PYTHONPATH=python python3 python/tests/test_browser_unit.py

test-browser: lib
	$(CC) $(CFLAGS) -o tests/qihse_browser_fixture tests/qihse_browser_fixture.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/qihse_browser_fixture

# Python→Rust browser port (rust/qihse-rs, feature python-port): hermetic unit
# lanes — scripted fleets, a loopback RESP mock, synthetic ES256 ceremonies; no
# engine, keys or data dirs, loopback ephemeral ports only. The added
# python_storage test runs against the real engine in a private auth/data dir.
.PHONY: test-rust-browser-unit
# `--lib` is filtered to python_browser:: because the crate's pre-existing
# native in-module tests (tests::test_kv_store) abort without audit init.
test-rust-browser-unit: lib test-rust-vector-parity
	LD_LIBRARY_PATH="$(CURDIR)$${LD_LIBRARY_PATH:+:$${LD_LIBRARY_PATH}}" cargo test --locked --offline --manifest-path rust/qihse-rs/Cargo.toml --features python-port --lib --jobs 60 -- python_browser::
	LD_LIBRARY_PATH="$(CURDIR)$${LD_LIBRARY_PATH:+:$${LD_LIBRARY_PATH}}" cargo test --locked --offline --manifest-path rust/qihse-rs/Cargo.toml --features python-port --test python_browser --test python_browser_webauthn --test python_browser_bridge --jobs 60
	LD_LIBRARY_PATH="$(CURDIR)$${LD_LIBRARY_PATH:+:$${LD_LIBRARY_PATH}}" cargo test --locked --offline --manifest-path rust/qihse-rs/Cargo.toml --features python-port --test python_storage --jobs 60
	LD_LIBRARY_PATH="$(CURDIR)$${LD_LIBRARY_PATH:+:$${LD_LIBRARY_PATH}}" cargo test --locked --offline --manifest-path rust/qihse-rs/Cargo.toml --features python-port --bin qihse-browser --jobs 60

# Isolated native-backed vector persistence and principal-scope regression.
RUST_VECTOR_TARGET_DIR ?= $(CURDIR)/build/rust-python-vector
RUST_VECTOR_RUSTUP ?= $(HOME)/.cargo/bin/rustup
RUST_VECTOR_TOOLCHAIN ?= stable
RUST_VECTOR_CARGO ?= $(shell "$(RUST_VECTOR_RUSTUP)" which cargo --toolchain "$(RUST_VECTOR_TOOLCHAIN)" 2>/dev/null || command -v cargo)
RUST_VECTOR_RUSTC ?= $(shell "$(RUST_VECTOR_RUSTUP)" which rustc --toolchain "$(RUST_VECTOR_TOOLCHAIN)" 2>/dev/null || command -v rustc)
.PHONY: test-rust-vector-parity
test-rust-vector-parity: lib
	RUSTC="$(RUST_VECTOR_RUSTC)" LD_LIBRARY_PATH="$(CURDIR)$${LD_LIBRARY_PATH:+:$${LD_LIBRARY_PATH}}" CARGO_TARGET_DIR="$(RUST_VECTOR_TARGET_DIR)" $(RUST_VECTOR_CARGO) test --locked --offline --manifest-path rust/qihse-rs/Cargo.toml --features python-port --test python_vector --jobs 60

# Invariant-3 gate for the Rust browser bridge: the same C fixture
# (low-clearance ANALYST, tenant principal, classified sentinels) drives the
# in-process Rust bridge through QIHSE_BROWSER_TEST_RUNNER, plus a
# touch-confirmed dispatch control against the real engine. Serial: it runs the
# fixture engine and hammers the operator account server-side.
.PHONY: test-rust-browser
test-rust-browser: lib
	cargo build --locked --offline --manifest-path rust/qihse-rs/Cargo.toml --features python-port --bin qihse_browser_negative --jobs 60
	$(CC) $(CFLAGS) -o tests/qihse_browser_fixture tests/qihse_browser_fixture.c -L. -lqihse $(LDFLAGS)
	QIHSE_BROWSER_TEST_RUNNER="$(CURDIR)/rust/qihse-rs/target/debug/qihse_browser_negative" LD_LIBRARY_PATH=. ./tests/qihse_browser_fixture 0

# Explicit opt-in proof diagnostic, using the existing classified-data C fixture.
# The Rust test binary is compiled before the fixture starts its loopback server.
.PHONY: test-keystone-proof-real-resp
test-keystone-proof-real-resp:
	test -f libqihse.so
	cargo test --locked --offline --manifest-path rust/qihse-rs/Cargo.toml --features python-port --lib --jobs 60 --no-run
	$(CC) $(CFLAGS) -o tests/qihse_browser_fixture tests/qihse_browser_fixture.c -L. -lqihse $(LDFLAGS)
	QIHSE_BROWSER_TEST_RUNNER="sh tests/run_keystone_proof_real_resp.sh" LD_LIBRARY_PATH=. ./tests/qihse_browser_fixture 0

# Native collection previews: real principal/SCI denial and oversized replies.
.PHONY: test-resp-preview-bounds
test-resp-preview-bounds: lib
	$(CC) $(CFLAGS) -UNDEBUG -DQIHSE_AIMEM_DURABILITY_TEST -Wl,--export-dynamic \
	    -o tests/test_resp_preview_bounds tests/test_resp_preview_bounds.c \
	    src/black_hole/qihse_kv_store.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_resp_preview_bounds

# V1 operations/display HTTP adapter: the real-engine fixture supplies low
# clearance + SCI sentinels and the runner checks v1 denial independently.
.PHONY: test-rust-api
test-rust-api: lib test-resp-preview-bounds
	cargo build --locked --offline --manifest-path rust/qihse-rs/Cargo.toml --features python-port --bin qihse_browser_negative --jobs 60
	$(CC) $(CFLAGS) -o tests/qihse_browser_fixture tests/qihse_browser_fixture.c -L. -lqihse $(LDFLAGS)
	QIHSE_BROWSER_TEST_RUNNER="$(CURDIR)/rust/qihse-rs/target/debug/qihse_browser_negative --v1" LD_LIBRARY_PATH=. ./tests/qihse_browser_fixture 0
	QIHSE_BROWSER_TEST_RUNNER="$(CURDIR)/rust/qihse-rs/target/debug/qihse_browser_negative" LD_LIBRARY_PATH=. ./tests/qihse_browser_fixture 0

# W2.4: NODE_CAP payloads as durable federation/node/<uuid> records.
test-node-cap-records: lib
	$(CC) $(CFLAGS) -o tests/test_node_cap_records tests/test_node_cap_records.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_node_cap_records

# §25 controller-facing API: typed RESP client (qihse_controller).
test-controller-api: lib
	$(CC) $(CFLAGS) -o tests/test_controller_api tests/test_controller_api.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_controller_api

test-federation-mtls: lib
	$(CC) $(CFLAGS) -o tests/test_federation_mtls tests/test_federation_mtls.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_federation_mtls

test-federation-repl: lib
	$(CC) $(CFLAGS) -o tests/test_federation_repl tests/test_federation_repl.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_federation_repl

test-federation-transport: lib
	$(CC) $(CFLAGS) -o tests/test_federation_transport tests/test_federation_transport.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_federation_transport

# Disposable Rust-to-C mTLS verification uses loopback only in this test build.
.PHONY: test-rust-mesh-native
test-rust-mesh-native: lib
	$(CC) $(CFLAGS) -Wno-unused-function -shared -o tests/libqihse_mesh_fixture.so tests/qihse_mesh_native_fixture.c -L. -lqihse -Wl,--disable-new-dtags -Wl,-rpath,$(CURDIR) $(LDFLAGS)
	RUSTFLAGS="--cfg mesh_native_fixture --check-cfg=cfg(mesh_native_fixture) -L native=$(CURDIR) -L native=$(CURDIR)/tests -C link-arg=-Wl,--disable-new-dtags -C link-arg=-Wl,-rpath,$(CURDIR) -C link-arg=-Wl,-rpath,$(CURDIR)/tests" cargo test --locked --offline --manifest-path rust/qihse-mesh/Cargo.toml --features native-federation --lib native_verified_link_over_real_federation_tls --jobs 60

test-federation-ca: lib
	$(CC) $(CFLAGS) -o tests/test_federation_ca tests/test_federation_ca.c \
	    src/federation/qihse_ca_provision.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_federation_ca

test-federation-crl: lib
	$(CC) $(CFLAGS) -o tests/test_federation_crl tests/test_federation_crl.c \
	    src/federation/qihse_ca_provision.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_federation_crl

test-backup-auth: lib
	$(CC) $(CFLAGS) -I./core -o tests/test_backup_auth tests/test_backup_auth.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_backup_auth

test-controller-sdk-py: lib
	PYTHONPATH=python LD_LIBRARY_PATH=. python3 -m unittest discover -s python/tests -p test_controller_sdk.py

test-kp14-artifact-durable: lib
	$(CC) $(CFLAGS) -o tests/test_analysis_artifact_durable tests/test_analysis_artifact_durable.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_analysis_artifact_durable

test-kp14-keystone-integration: lib
	$(CC) $(CFLAGS) -o tests/test_analysis_artifact_keystone_integration tests/test_analysis_artifact_keystone_integration.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_analysis_artifact_keystone_integration

# KP14 canonical manifest, durable store, and Keystone integration tests.
test-kp14-artifact-contract: lib
	$(CC) $(CFLAGS) -o tests/test_analysis_artifact tests/test_analysis_artifact.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_analysis_artifact
	$(CC) $(CFLAGS) -o tests/test_analysis_artifact_transaction_gap tests/test_analysis_artifact_transaction_gap.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_analysis_artifact_transaction_gap
	$(CC) $(CFLAGS) -o tests/test_analysis_artifact_durable tests/test_analysis_artifact_durable.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_analysis_artifact_durable
	$(CC) $(CFLAGS) -o tests/test_analysis_artifact_keystone_integration tests/test_analysis_artifact_keystone_integration.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_analysis_artifact_keystone_integration

test-serial: test-kp14-artifact-contract

# W7 item 5: classification-preserving KEYSTONE feed over the wire.
test-keystone-feed-wire: lib
	$(CC) $(CFLAGS) -o tests/qihse_keystone_feed_fixture tests/qihse_keystone_feed_fixture.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/qihse_keystone_feed_fixture

# W7 item 4: external clients reach --pqc-require nodes via QKP1.
tests/rust_controller_qkp_fixture: tests/rust_controller_qkp_fixture.c lib
	$(CC) $(CFLAGS) -o $@ $< -L. -lqihse $(LDFLAGS)

test-controller-qkp: lib cluster-daemon tests/rust_controller_qkp_fixture
	$(CC) $(CFLAGS) -Wl,--wrap=qihse_qkp_session_free -o tests/test_controller_qkp tests/test_controller_qkp.c src/controller/qihse_controller.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_controller_qkp
	PYTHONPATH=python LD_LIBRARY_PATH=. python3 python/tests/test_controller_qkp.py
	LD_LIBRARY_PATH="$(CURDIR)$${LD_LIBRARY_PATH:+:$${LD_LIBRARY_PATH}}" cargo test --locked --offline --manifest-path rust/qihse-rs/Cargo.toml --features python-port --bin qihse-browser --test controller_qkp --jobs 60

test-consensus: lib
	$(CC) $(CFLAGS) -o tests/test_consensus tests/test_consensus.c src/federation/qihse_consensus.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_consensus

test-consensus-wire: lib
	$(CC) $(CFLAGS) -o tests/test_consensus_wire tests/test_consensus_wire.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_consensus_wire

test-consensus-snapshot-stage: lib
	$(CC) $(CFLAGS) -o tests/test_consensus_snapshot_stage tests/test_consensus_snapshot_stage.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_consensus_snapshot_stage

test-consensus-channel: lib
	$(CC) $(CFLAGS) -o tests/test_consensus_channel tests/test_consensus_channel.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_consensus_channel

test-consensus-mesh: lib
	mkdir -p build && chmod 0700 build
	$(CC) $(CFLAGS) -DQIHSE_CONSENSUS_MESH_TESTING -o tests/test_consensus_mesh tests/test_consensus_mesh.c src/federation/qihse_consensus_mesh.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_consensus_mesh

.PHONY: test-blob-archive
test-blob-archive: lib
	mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_blob_archive tests/test_blob_archive.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_blob_archive

test-serial: test-blob-archive

test-consensus-blob-channel: lib
	$(CC) $(CFLAGS) -o tests/test_consensus_blob_channel tests/test_consensus_blob_channel.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_consensus_blob_channel

test-fed-sim: lib
	$(CC) $(CFLAGS) -o tests/test_federation_sim tests/test_federation_sim.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_federation_sim

test-incremental-export: lib
	$(CC) $(CFLAGS) -o tests/test_incremental_export tests/test_incremental_export.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_incremental_export

.PHONY: test-kv-snapshot-checkpoint
test-kv-snapshot-checkpoint: lib
	@mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic -o tests/test_kv_snapshot_checkpoint tests/test_kv_snapshot_checkpoint.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_kv_snapshot_checkpoint

test-serial: test-kv-snapshot-checkpoint

.PHONY: test-shared-backup
test-shared-backup: lib
	@mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic -o tests/test_shared_backup tests/test_shared_backup.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_shared_backup

test-serial: test-shared-backup

.PHONY: test-shared-backup-enospc
test-shared-backup-enospc: lib
	@mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic -o build/test_shared_backup_enospc tests/test_shared_backup.c -L. -lqihse $(LDFLAGS)
	bash tests/run_shared_backup_enospc.sh ./build/test_shared_backup_enospc
	bash tests/run_shared_backup_enospc.sh ./build/test_shared_backup_enospc --capacity-export

test-serial: test-shared-backup-enospc

.PHONY: test-shared-backup-enospc-sanitize
test-shared-backup-enospc-sanitize: lib
	@mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=undefined -Wl,--export-dynamic -o build/test_shared_backup_enospc_sanitize tests/test_shared_backup.c src/tractable/qihse_shared_backup.c -L. -lqihse $(LDFLAGS)
	ASAN_OPTIONS=abort_on_error=1:detect_leaks=1 bash tests/run_shared_backup_enospc.sh ./build/test_shared_backup_enospc_sanitize
	ASAN_OPTIONS=abort_on_error=1:detect_leaks=1 bash tests/run_shared_backup_enospc.sh ./build/test_shared_backup_enospc_sanitize --capacity-export

.PHONY: test-shared-backup-sanitize
test-shared-backup-sanitize: lib
	@mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=undefined -Wl,--export-dynamic -o build/test_shared_backup_sanitize tests/test_shared_backup.c src/tractable/qihse_shared_backup.c -L. -lqihse $(LDFLAGS)
	ASAN_OPTIONS=abort_on_error=1:detect_leaks=1 LD_LIBRARY_PATH=. ./build/test_shared_backup_sanitize

.PHONY: check-shared-backup-stack
check-shared-backup-stack:
	@mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -fstack-usage -Werror=stack-usage=16384 -c src/tractable/qihse_shared_backup.c -o build/shared_backup_stack.o
	$(CC) $(CFLAGS) -UNDEBUG -fstack-usage -Werror=stack-usage=16384 -c tests/test_shared_backup.c -o build/shared_backup_test_stack.o

test-replica-security: lib
	$(CC) $(CFLAGS) -o tests/test_replica_security_regression tests/test_replica_security_regression.c -L. -lqihse $(LDFLAGS)
	@replica_test_dir=$$(mktemp -d build/qihse-replica-security-XXXXXX); \
	  trap "python3 -c 'import pathlib,sys; p=pathlib.Path(sys.argv[1]); [x.unlink() for x in p.iterdir() if x.is_file()]; p.rmdir()' \"$$replica_test_dir\"; rm -f tests/test_replica_security_regression" EXIT; \
	  QIHSE_REPLICA_SECURITY_DIR="$$replica_test_dir" LD_LIBRARY_PATH=. ./tests/test_replica_security_regression

test-replica-qkp: lib
	$(CC) $(CFLAGS) -o tests/test_replica_qkp_negative tests/test_replica_qkp_negative.c -L. -lqihse $(LDFLAGS)
	@replica_qkp_dir=$$(mktemp -d build/qihse-repl-qkp-XXXXXX); \
	  status=0; ulimit -c 0; \
	  QIHSE_REPLICA_QKP_DIR="$$replica_qkp_dir" LD_LIBRARY_PATH=. ./tests/test_replica_qkp_negative || status=$$?; \
	  python3 -c 'import shutil,sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "$$replica_qkp_dir"; \
	  rm -f tests/test_replica_qkp_negative; exit $$status

test-replica-crash: lib
	$(CC) $(CFLAGS) -DQIHSE_REPLICA_CRASH_TEST -Wl,--export-dynamic -o tests/test_replica_crash_recovery tests/test_replica_crash_recovery.c src/black_hole/qihse_kv_store.c -L. -lqihse $(LDFLAGS)
	@replica_crash_dir=$$(mktemp -d build/qihse-repl-crash-XXXXXX); \
	  status=0; ulimit -c 0; \
	  QIHSE_REPLICA_CRASH_DIR="$$replica_crash_dir" LD_LIBRARY_PATH=. ./tests/test_replica_crash_recovery || status=$$?; \
	  python3 -c 'import shutil,sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "$$replica_crash_dir"; \
	  rm -f tests/test_replica_crash_recovery; exit $$status

test-federation-rejoin: lib
	$(CC) $(CFLAGS) -o tests/test_federation_rejoin tests/test_federation_rejoin.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_federation_rejoin

test-federation-backup: lib
	$(CC) $(CFLAGS) -o tests/test_federation_backup tests/test_federation_backup.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_federation_backup

test-keystone-feed-w25: lib
	$(CC) $(CFLAGS) -o tests/test_keystone_feed_w25 tests/test_keystone_feed_w25.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_keystone_feed_w25

test-ai-memory: lib
	$(CC) $(CFLAGS) -o tests/test_ai_memory tests/test_ai_memory.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ai_memory

test-ai-memory-embed: lib
	$(CC) $(CFLAGS) -o tests/test_ai_memory_embed tests/test_ai_memory_embed.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ai_memory_embed

test-ai-memory-ext: lib
	$(CC) $(CFLAGS) -o tests/test_ai_memory_ext tests/test_ai_memory_ext.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ai_memory_ext

test-fabric-jobs: lib
	$(CC) $(CFLAGS) -o tests/test_fabric_jobs tests/test_fabric_jobs.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_fabric_jobs

test-aimem-resp: lib
	$(CC) $(CFLAGS) -o tests/test_aimem_resp tests/test_aimem_resp.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_aimem_resp

.PHONY: test-aimem-scoped-auth-matrix
test-aimem-scoped-auth-matrix: lib
	$(CC) $(CFLAGS) -o tests/test_aimem_scoped_auth_matrix tests/test_aimem_scoped_auth_matrix.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_aimem_scoped_auth_matrix

test-aimem-hax-store-limit: lib
	$(CC) $(CFLAGS) -o tests/test_aimem_hax_store_limit tests/test_aimem_hax_store_limit.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_aimem_hax_store_limit

test-aimem-handoff-labels: lib
	$(CC) $(CFLAGS) -o tests/test_aimem_handoff_labels tests/test_aimem_handoff_labels.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_aimem_handoff_labels

.PHONY: test-supermemory-handoff test-supermemory-profile test-supermemory-knowledge test-supermemory-handoff-qkp test-supermemory-profile-qkp test-supermemory-knowledge-qkp
test-supermemory-handoff:
	python3 -m unittest discover -s plugins/supermemory/tests -p 'test_mcp_server.py' -v

test-supermemory-profile:
	python3 -m unittest discover -s plugins/supermemory/tests -p 'test_profile.py' -v

test-supermemory-knowledge:
	python3 -m unittest discover -s plugins/supermemory/tests -p 'test_knowledge.py' -v

test-supermemory-handoff-qkp: lib
	$(CC) $(CFLAGS) -o build/supermemory_handoff_qkp_fixture tests/supermemory_handoff_qkp_fixture.c -L. -lqihse $(LDFLAGS)
	PYTHONDONTWRITEBYTECODE=1 LD_LIBRARY_PATH=. python3 tests/test_supermemory_handoff_qkp.py

test-supermemory-profile-qkp: lib
	$(CC) $(CFLAGS) -o build/supermemory_handoff_qkp_fixture tests/supermemory_handoff_qkp_fixture.c -L. -lqihse $(LDFLAGS)
	PYTHONDONTWRITEBYTECODE=1 LD_LIBRARY_PATH=. python3 tests/test_supermemory_profile_qkp.py

test-supermemory-knowledge-qkp: lib
	$(CC) $(CFLAGS) -o build/supermemory_handoff_qkp_fixture tests/supermemory_handoff_qkp_fixture.c -L. -lqihse $(LDFLAGS)
	PYTHONDONTWRITEBYTECODE=1 LD_LIBRARY_PATH=. python3 tests/test_supermemory_knowledge_qkp.py

build/aimem_provenance_qkp_fixture: tests/supermemory_handoff_qkp_fixture.c lib
	$(CC) $(CFLAGS) -o $@ $< -L. -lqihse $(LDFLAGS)

.PHONY: test-aimem-provenance-qkp test-rust-aimem-provenance-qkp
test-aimem-provenance-qkp: build/aimem_provenance_qkp_fixture
	PYTHONDONTWRITEBYTECODE=1 LD_LIBRARY_PATH=. python3 tests/test_aimem_provenance_qkp.py

test-rust-aimem-provenance-qkp: build/aimem_provenance_qkp_fixture
	LD_LIBRARY_PATH="$(CURDIR)" $(RUST_CARGO) test --locked --offline --jobs 30 --manifest-path rust/qihse-rs/Cargo.toml --features python-port --test python_remote provenance_ -- --include-ignored

test-serial: test-rust-aimem-provenance-qkp

test-kv-change-meta-auth: lib
	$(CC) $(CFLAGS) -o tests/test_kv_change_meta_auth tests/test_kv_change_meta_auth.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_kv_change_meta_auth

.PHONY: test-kv-delete-receipt
test-kv-delete-receipt: lib
	$(CC) $(CFLAGS) -DQIHSE_AIMEM_DURABILITY_TEST -Wl,--export-dynamic -o tests/test_kv_delete_receipt tests/test_kv_delete_receipt.c src/black_hole/qihse_kv_store.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_kv_delete_receipt

test-aimem-forget-scoped-receipt: lib
	$(CC) $(CFLAGS) -o tests/test_aimem_forget_scoped_receipt tests/test_aimem_forget_scoped_receipt.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_aimem_forget_scoped_receipt

.PHONY: test-aimem-forget-scoped-crash
test-aimem-forget-scoped-crash: lib
	$(CC) $(CFLAGS) -DQIHSE_AIMEM_DURABILITY_TEST -Wl,--export-dynamic -o tests/test_aimem_forget_scoped_crash tests/test_aimem_forget_scoped_receipt.c src/black_hole/qihse_kv_store.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_aimem_forget_scoped_crash

test-aimem-knowledge: lib
	$(CC) $(CFLAGS) -o tests/test_aimem_knowledge tests/test_aimem_knowledge.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_aimem_knowledge

test-aimem-qh05-08: lib
	$(CC) $(CFLAGS) -o tests/test_aimem_qh05_08 tests/test_aimem_qh05_08.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_aimem_qh05_08

test-aimem-qh08: lib
	$(CC) $(CFLAGS) -Wl,--export-dynamic -o tests/test_aimem_qh08 tests/test_aimem_qh08.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_aimem_qh08

test-aimem-qh08-resp: lib
	$(CC) $(CFLAGS) -o tests/test_aimem_qh08_resp tests/test_aimem_qh08_resp.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_aimem_qh08_resp

test-workload-admission: lib
	@mkdir -p build && chmod 0700 build
	$(CC) $(CFLAGS) -o tests/test_workload_admission tests/test_workload_admission.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_workload_admission

test-aimem-workload-admission: lib
	@mkdir -p build && chmod 0700 build
	$(CC) $(CFLAGS) -Wl,--export-dynamic -o tests/test_aimem_workload_admission tests/test_aimem_workload_admission.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_aimem_workload_admission

# QH-00: separate process instances; SIGKILL immediately after durable ACK.
test-aimem-durable-crash: lib
	@mkdir -p build && chmod 0700 build
	$(CC) $(CFLAGS) -DQIHSE_AIMEM_DURABILITY_TEST -Wl,--export-dynamic -o tests/test_aimem_durable_crash tests/test_aimem_durable_crash.c src/black_hole/qihse_kv_store.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_aimem_durable_crash

test-aimem-idem-migration: lib
	@mkdir -p build && chmod 0700 build
	$(CC) $(CFLAGS) -o tests/test_aimem_idem_migration tests/test_aimem_idem_migration.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_aimem_idem_migration

test-hax-recall-fixture: lib
	@mkdir -p build && chmod 0700 build
	$(CC) $(CFLAGS) -o tests/test_aimem_hax_recall_fixture tests/test_aimem_hax_recall_fixture.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_aimem_hax_recall_fixture

.PHONY: bench-hax-recall
bench-hax-recall: lib
ifeq ($(QIHSE_ENABLE_AIMEM_KEYSTONE),1)
	@mkdir -p build && chmod 0700 build
	$(CC) $(CFLAGS) -o tests/test_aimem_hax_recall_fixture tests/test_aimem_hax_recall_fixture.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_aimem_hax_recall_fixture --benchmark
else
	@echo 'Semantic/hybrid benchmark requires QIHSE_ENABLE_AIMEM_KEYSTONE=1 and a configured provider' >&2
	@false
endif

test-python-aimem-sdk: lib
	PYTHONPATH=python LD_LIBRARY_PATH=. python3 tests/test_python_aimem_sdk.py -v

bench-aimem-durability: lib
	$(CC) $(CFLAGS) -o benchmarks/qihse_aimem_durability_bench benchmarks/qihse_aimem_durability_bench.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./benchmarks/qihse_aimem_durability_bench $(ARGS)

# QH-00 stage 2: kill after the canonical record but before the map exists.
test-aimem-replay-recovery: lib
	@mkdir -p build && chmod 0700 build
	$(CC) $(CFLAGS) -o tests/test_aimem_replay_recovery tests/test_aimem_replay_recovery.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_aimem_replay_recovery

# Focused aggregate for the active W10 AIMEM workstream.
test-w10-aimem: test-ai-memory test-ai-memory-embed test-ai-memory-ext \
		test-aimem-resp test-aimem-scoped-auth-matrix test-aimem-durable-crash \
		test-aimem-replay-recovery test-aimem-knowledge \
		test-aimem-idem-migration test-aimem-scope-index test-aimem-qh05-08 \
		test-aimem-qh08 test-aimem-qh08-resp test-backup-cli \
		test-aimem-legacy-inventory test-aimem-migration-cli test-aimem-projection-store

.PHONY: test-aimem-keystone-projection
test-aimem-keystone-projection: lib
ifeq ($(QIHSE_ENABLE_AIMEM_KEYSTONE),1)
	$(CC) $(CFLAGS) -o tests/test_aimem_keystone_projection tests/test_aimem_keystone_projection.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_aimem_keystone_projection
else
	@echo 'Set QIHSE_ENABLE_AIMEM_KEYSTONE=1 and QIHSE_AIMEM_KEYSTONE_INCLUDE to run this test' >&2
	@false
endif

.PHONY: test-aimem-projection-qkp
test-aimem-projection-qkp: redis-server
ifeq ($(QIHSE_ENABLE_AIMEM_KEYSTONE),1)
	PYTHONPATH=python LD_LIBRARY_PATH=. python3 tests/test_aimem_projection_qkp.py
else
	@echo 'Set QIHSE_ENABLE_AIMEM_KEYSTONE=1 and QIHSE_AIMEM_KEYSTONE_INCLUDE to run this test' >&2
	@false
endif

.PHONY: test-aimem-projection-store
test-aimem-projection-store:
	$(CC) $(CFLAGS) -o tests/test_aimem_projection_store tests/test_aimem_projection_store.c src/spinnaker/qihse_aimem_projection_store.c -lsqlite3 -lcrypto -lm
	./tests/test_aimem_projection_store

.PHONY: test-aimem-projection-model-swap
test-aimem-projection-model-swap: lib
ifeq ($(QIHSE_ENABLE_AIMEM_KEYSTONE),1)
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic \
	    -o tests/test_aimem_projection_model_swap \
	    tests/test_aimem_projection_model_swap.c -L. -lqihse $(LDFLAGS)
	QIHSE_AIMEM_KEYSTONE_TEST_LIBRARY="$${QIHSE_AIMEM_KEYSTONE_TEST_LIBRARY:-../KEYSTONE/libkeystone.so}" \
	    LD_LIBRARY_PATH=. ./tests/test_aimem_projection_model_swap
else
	@echo 'Set QIHSE_ENABLE_AIMEM_KEYSTONE=1 and QIHSE_AIMEM_KEYSTONE_INCLUDE to run this test' >&2
	@false
endif

.PHONY: test-aimem-scope-index
test-aimem-scope-index: lib
	$(CC) $(CFLAGS) -o tests/test_aimem_scope_index tests/test_aimem_scope_index.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_aimem_scope_index

test-fabric-dispatch: lib
	$(CC) $(CFLAGS) -o tests/test_fabric_dispatch tests/test_fabric_dispatch.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_fabric_dispatch

test-group-push: lib
	$(CC) $(CFLAGS) -o tests/test_group_push tests/test_group_push.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_group_push

test-overlay: lib
	$(CC) $(CFLAGS) -o tests/test_overlay tests/test_overlay.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_overlay

test-dht-peer-exchange: lib
	$(CC) $(CFLAGS) -o tests/test_dht_peer_exchange tests/test_dht_peer_exchange.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_dht_peer_exchange

test-operator-mode: lib
	$(CC) $(CFLAGS) -o tests/test_operator_mode tests/test_operator_mode.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_operator_mode

test-uwp-regression: tests/test_uwp_regression
	LD_LIBRARY_PATH=. ./tests/test_uwp_regression

tests/test_uwp_regression: tests/test_uwp_regression.c libqihse.so
	$(CC) $(CFLAGS) -I. -I./include tests/test_uwp_regression.c -L. -lqihse -lpthread -lm -o tests/test_uwp_regression

test-uwp-metrics: tests/test_uwp_metrics
	LD_LIBRARY_PATH=. ./tests/test_uwp_metrics

tests/test_uwp_metrics: tests/test_uwp_metrics.c libqihse.so
	$(CC) $(CFLAGS) -I. -I./include tests/test_uwp_metrics.c -L. -lqihse -lpthread -lm -o tests/test_uwp_metrics

test-uwp-tls: tests/test_uwp_tls_integration
	LD_LIBRARY_PATH=. ./tests/test_uwp_tls_integration

tests/test_uwp_tls_integration: tests/test_uwp_tls_integration.c libqihse.so
	$(CC) $(CFLAGS) -I. -I./include tests/test_uwp_tls_integration.c -L. -lqihse -lssl -lcrypto -lpthread -lm -o tests/test_uwp_tls_integration

test-uwp-concurrency: tests/test_uwp_concurrency
	LD_LIBRARY_PATH=. ./tests/test_uwp_concurrency

tests/test_uwp_concurrency: tests/test_uwp_concurrency.c libqihse.so
	$(CC) $(CFLAGS) -I. -I./include tests/test_uwp_concurrency.c -L. -lqihse -lpthread -lm -o tests/test_uwp_concurrency

test-uwp-real-engines: tests/test_uwp_real_engines
	LD_LIBRARY_PATH=. ./tests/test_uwp_real_engines

tests/test_uwp_real_engines: tests/test_uwp_real_engines.c libqihse.so
	$(CC) $(CFLAGS) -I. -I./include tests/test_uwp_real_engines.c -L. -lqihse -lpthread -lm -o tests/test_uwp_real_engines

fuzz-uwp: tests/fuzz_uwp
	@echo "Build with: clang -fsanitize=fuzzer -DFUZZER_STANDALONE_MAIN=0 -I. -I./include tests/fuzz_uwp.c -L. -lqihse -lpthread -lm -o tests/fuzz_uwp"
	@echo "Run with: ./tests/fuzz_uwp -max_total_time=60"

tests/fuzz_uwp: tests/fuzz_uwp.c libqihse.so
	$(CC) $(CFLAGS) -I. -I./include tests/fuzz_uwp.c -L. -lqihse -lpthread -lm -o tests/fuzz_uwp

.PHONY: test-vector-cli
test-vector-cli: lib keygen
	python3 -m unittest discover -s tests -p 'test_vector_cli.py' -v

# One fast command for the whole authenticated vector boundary: all focused
# native vector targets run in parallel (~3-4 min wall, no full suite).
.PHONY: test-vector-boundary
test-vector-boundary:
	$(MAKE) -j30 test-vector-native-authorization test-vector-store-preflight \
	    test-vector-wal-admission test-vector-adapter-concurrency test-vector-spill-recovery \
	    test-vector-tenant-isolation test-vector-candidate-rerank test-vector-derived-lifecycle \
	    test-hnsw-allocation-failures test-graph-vector test-resp-hybrid test-persist

test-serial: test-vector-cli

test-persist: lib
	$(CC) $(CFLAGS) -o tests/qihse_vector_db_persistence_test \
	    tests/qihse_vector_db_persistence_test.c \
	    -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/qihse_vector_db_persistence_test

.PHONY: test-vector-native-authorization
test-vector-native-authorization: lib
	$(CC) $(CFLAGS) -o tests/test_vector_native_authorization \
	    tests/test_vector_native_authorization.c \
	    -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_vector_native_authorization

.PHONY: test-vector-store-preflight
test-vector-store-preflight: lib
	$(CC) $(CFLAGS) -I. -o tests/test_vector_store_loader_preflight \
	    tests/test_vector_store_loader_preflight.c \
	    -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_vector_store_loader_preflight

test-serial: test-vector-native-authorization test-vector-store-preflight

test-edge-persistence: lib
	$(CC) $(CFLAGS) -o tests/qihse_edge_persistence_test \
	    tests/qihse_edge_persistence_test.c \
	    -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/qihse_edge_persistence_test

test-serial: test-auth-privilege-boundary test-object-acl test-aggregate-hardened test-uwp-regression test-graph test-qkp-access-negative test-graph-vector test-cluster-slot test-cluster-numa test-resp-cluster test-resp-pubsub test-cluster-bus test-cluster-failover test-guard-throttle test-cluster-scatter test-cluster-brain test-brain-incidents test-brain-actuate test-brain-rebalance test-brain-fed-journal test-overlay test-dht-peer-exchange test-federation-f0 test-federation-f1 test-federation-f2 test-federation-f3 test-federation-f4 test-lease-liveness test-federation-f5 test-federation-f6 test-federation-f7 test-federation-f8 test-federation-f8-ops test-federation-fuzz test-federation-bus-trust test-node-cap-records test-federation-mtls test-federation-repl test-federation-transport test-federation-rejoin test-federation-ca test-federation-crl test-federation-backup test-backup-auth test-consensus test-consensus-wire test-consensus-snapshot-stage test-consensus-channel test-consensus-mesh test-consensus-blob-channel test-fed-sim test-incremental-export test-replica-security test-replica-qkp test-replica-crash test-controller-sdk-py test-keystone-feed-w25 test-ai-memory test-ai-memory-embed test-ai-memory-ext test-aimem-resp test-aimem-durable-crash test-aimem-replay-recovery test-aimem-qh05-08 test-fabric-jobs test-fabric-dispatch test-task test-omni test-e2e test-e2e-memory-planner test-persist test-bytecode test-document-store test-column-store test-fts-engine test-neural-fts-fusion test-resp-hybrid test-http-adapters test-timeseries test-event-stream test-routing-persistence test-trinary-codec test-memory-planner test-memory-topology-probe test-memory-planner-trace test-memory-allocation-policy test-memory-coherence test-memory-migration-policy test-memory-migration test-memory-device-placement test-memory-migration-backend test-memory-migration-scheduler test-quantization test-kv-read-integrity test-hnsw-anchor-seeding test-column-tsdb-anchor test-af-xdp-keystone-ingest test-dist-planner-hardware test-txn test-table-store-txn test-mvcc-delete test-indexes test-sql-completeness test-optimizer-governance test-sql-dml-exec test-bolt test-mongo-wire test-mongo-wire-security test-repl test-phase-c test-metrics-w52 test-parallel-query test-gold test-bus-signed-ops test-browser-unit test-browser test-snapshot-xfer test-federation-ingest test-controller-qkp test-keystone-feed-wire

test-serial: test-build-verification test-aimem-scope-index test-aimem-knowledge test-aimem-idem-migration
test-serial: test-aimem-hax-store-limit
test-serial: test-aimem-handoff-labels test-supermemory-handoff test-supermemory-profile test-supermemory-knowledge test-supermemory-handoff-qkp test-supermemory-profile-qkp test-supermemory-knowledge-qkp
test-serial: test-aimem-scoped-auth-matrix test-task-context-auth
test-serial: test-kv-change-meta-auth
test-serial: test-kv-delete-receipt
test-serial: test-aimem-forget-scoped-receipt
test-serial: test-aimem-forget-scoped-crash
test-serial: test-python-aimem-sdk
test-serial: test-hax-recall-fixture
test-serial: test-aimem-qh08 test-aimem-qh08-resp
test-serial: test-workload-admission test-aimem-workload-admission
test-serial: test-backup-cli test-aimem-legacy-inventory test-aimem-migration-cli
test-serial: test-wal-durability
test-serial: test-table-store-crash
test-serial: test-python-pg-sdk
test-serial: test-pg-wire-txn test-schema-recovery test-pgwire-service test-pgwire-app-compat

GOLD_PACK ?= tests/gold/pack.v1.gold
GOLD_WORKLOAD_BINS := $(shell sed -n '/^[[:space:]]*#/d; s/.*[[:space:]]bin=\([^[:space:]]*\/[^[:space:]]*\).*/\1/p' $(GOLD_PACK) 2>/dev/null)

# Build shared artifacts once, then run only audited independent tests in
# parallel OS processes. All other `test-serial:` prerequisites run serially;
# the nested-make gold pack runs last. Both schedulers use exactly 60 jobs.
# The CT1 host-auth/disposition targets are daemon tests that contend with the
# parallel lane, so they ride the suite's serial lane instead of make's -j60
# prerequisite graph (which would run them concurrently with test-parallel).
.PHONY: test-serial test-parallel test-parallel-runner
test: test-parallel test-ct1-recovery-host-auth test-ct1-source-hold-resp test-ct-target-epoch-fence test-ct1-target-disposition test-ct1-target-disposition-resp test-ct-source-floor test-ct1-source-floor-resp
test-serial: test-ct1-recovery-host-auth test-ct1-source-hold-resp test-ct-target-epoch-fence test-ct1-target-disposition test-ct1-target-disposition-resp test-ct-source-floor test-ct1-source-floor-resp
test-parallel-runner:
	PYTHONPATH=tests python3 -m unittest -v test_parallel_suite test_gold_parallel

test-serial: test-parallel-runner test-trinary-trie-foreach test-subscription-plugin-abi
.PHONY: test-subscription-plugin-abi
test-subscription-plugin-abi: lib
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_subscription_plugin_abi tests/test_subscription_plugin_abi.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_subscription_plugin_abi

.PHONY: test-trinary-trie-foreach
test-trinary-trie-foreach:
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--wrap=malloc -o tests/test_trinary_trie_foreach tests/test_trinary_trie_foreach.c algorithms/qihse_trinary_trie.c
	./tests/test_trinary_trie_foreach

test-serial: test-public-api-install test-sql-cpp-headers test-python-pg-tls test-rust-pg-tls test-rust-sdk test-rust-qkp-preview test-machine-token-refresh test-rust-browser-unit test-rust-browser test-rust-api test-rust-http-influx
test-parallel: lib admin-cli redis-server cluster-daemon tests/gold/gold_runner $(GOLD_WORKLOAD_BINS)
	@if [ -n "$(TEST_JOBS)" ] && [ "$(TEST_JOBS)" != 60 ]; then echo 'TEST_JOBS is fixed at 60' >&2; exit 2; fi
	GOLD_PACK='$(GOLD_PACK)' python3 tests/run_parallel_suite.py --jobs 60

test-schema-recovery: lib
	$(CC) $(CFLAGS) -o tests/test_schema_recovery tests/test_schema_recovery.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_schema_recovery

test-pgwire-service:
	python3 tests/test_pgwire_service.py

test-pgwire-app-compat:
	python3 -c 'import pytest, psycopg2, psycopg, asyncpg'
	python3 -m pytest -q tests/test_pgwire_app_compat.py tests/test_pgwire_numeric.py

.PHONY: test-sql-cpp-headers test-python-pg-tls test-rust-pg-tls test-rust-sdk test-rust-qkp-preview test-machine-token-refresh
test-sql-cpp-headers: lib
	python3 tests/test_sql_cpp_headers.py

test-python-pg-tls:
	python3 -m pytest -q tests/test_python_pg_tls.py

test-rust-pg-tls:
	python3 -m pytest -q sdks/rust/tests/test_tls.py

test-rust-sdk:
	cargo test --locked --offline --manifest-path sdks/rust/Cargo.toml --jobs 60

test-rust-qkp-preview: lib
	LD_LIBRARY_PATH="$(CURDIR)$${LD_LIBRARY_PATH:+:$${LD_LIBRARY_PATH}}" cargo test --locked --offline --manifest-path sdks/rust/Cargo.toml --features qkp-admin-auth-preview --jobs 60

test-machine-token-refresh: lib
	python3 tests/test_machine_token_refresh.py


# --- W5.3 gold validation suite -------------------------------------------
# One entry point for the versioned workload pack under tests/gold/.  The pack
# is data: adding a workload is a pack edit, not a Makefile edit.  The pack
# names the binaries the Makefile must build (bin=) and runs everything else
# through the targets that already exist.  GOLD_PACK pins the pack version;
# GOLD_STRICT=1 makes known defects and recorded coverage gaps fatal (the
# runner then exits 2).
test-gold: lib cluster-daemon tests/gold/gold_runner $(GOLD_WORKLOAD_BINS)
	LD_LIBRARY_PATH=. ./tests/gold/gold_runner $(GOLD_PACK)

tests/gold/gold_runner: tests/gold/gold_runner.c libqihse.so
	$(CC) $(CFLAGS) -o tests/gold/gold_runner tests/gold/gold_runner.c -L. -lqihse $(LDFLAGS)

tests/gold/workloads/%: tests/gold/workloads/%.c libqihse.so
	$(CC) $(CFLAGS) -o $@ $< -L. -lqihse $(LDFLAGS)

# --- Architecture-document reconciliation tests ---------------------------
# Each of these is named by the corresponding document under docs/architecture/.

test-txn: lib
	$(CC) $(CFLAGS) -o tests/test_txn tests/test_txn.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_txn

test-txn-durable-2pc: lib
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic -o tests/test_txn_durable_2pc tests/test_txn_durable_2pc.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_txn_durable_2pc

.PHONY: test-sql-blob-txn-2pc
test-sql-blob-txn-2pc: lib
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic \
	    -o tests/test_sql_blob_txn_2pc tests/test_sql_blob_txn_2pc.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_sql_blob_txn_2pc

.PHONY: test-sql-receipt-recovery test-sql-receipt-recovery-sanitize check-sql-receipt-stack
test-sql-receipt-recovery: lib
	mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic -o build/test_sql_receipt_recovery tests/test_sql_blob_txn_2pc.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./build/test_sql_receipt_recovery --receipt-suite

test-sql-receipt-recovery-sanitize: lib
	mkdir -p build
	$(CC) $(filter-out -O3,$(CFLAGS)) -UNDEBUG -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=undefined -Wl,--export-dynamic -o build/test_sql_receipt_recovery_sanitize tests/test_sql_blob_txn_2pc.c src/tractable/qihse_table_store.c -L. -lqihse $(LDFLAGS)
	ASAN_OPTIONS=abort_on_error=1:detect_leaks=1 LD_LIBRARY_PATH=. ./build/test_sql_receipt_recovery_sanitize --receipt-suite

test-serial: test-sql-receipt-recovery

check-sql-receipt-stack:
	mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -fstack-usage -Werror=stack-usage=16384 -c -o build/test_sql_receipt_recovery_stack.o tests/test_sql_blob_txn_2pc.c

.PHONY: test-w11-order-recovery
test-w11-order-recovery: lib
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic \
	    -o tests/test_w11_order_recovery tests/test_w11_order_recovery.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_w11_order_recovery

test-serial: test-w11-order-recovery

.PHONY: test-w11-order-recovery-sanitize check-w11-order-stack
test-w11-order-recovery-sanitize: lib
	mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -O1 -g -fno-omit-frame-pointer \
	    -fsanitize=address,undefined -fno-sanitize-recover=undefined -Wl,--export-dynamic \
	    -o build/test_w11_order_recovery_sanitize tests/test_w11_order_recovery.c \
	    -L. -lqihse $(LDFLAGS)
	ASAN_OPTIONS=abort_on_error=1:detect_leaks=1 LD_LIBRARY_PATH=. ./build/test_w11_order_recovery_sanitize

check-w11-order-stack:
	mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -fstack-usage -Werror=stack-usage=16384 \
	    -c -o build/test_w11_order_recovery_stack.o tests/test_w11_order_recovery.c

# WAL durability error propagation uses a syscall shim to inject fdatasync
# failures deterministically; this standalone test links the WAL implementation
# directly so the shim cannot affect unrelated library users.
test-wal-durability:
	$(CC) $(CFLAGS) -UNDEBUG -Dfdatasync=qihse_test_fdatasync \
	    -Dfsync=qihse_test_fsync -Dclose=qihse_test_close -o tests/test_wal_durability \
	    tests/test_wal_durability.c src/tractable/qihse_wal.c -pthread
	./tests/test_wal_durability

.PHONY: test-arena-bounds test-mvcc-gc-failure test-file-posix-io test-backup-merge-concurrent test-sql-delete-failures test-repl-close-failure
test-arena-bounds:
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_arena_bounds tests/test_arena_bounds.c src/black_hole/qihse_arena.c
	./tests/test_arena_bounds

test-mvcc-gc-failure:
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--wrap=qihse_arena_alloc -Wl,--wrap=malloc \
	    -o tests/test_mvcc_gc_failure tests/test_mvcc_gc_failure.c \
	    src/tractable/qihse_mvcc.c src/black_hole/qihse_arena.c -pthread
	./tests/test_mvcc_gc_failure

test-file-posix-io:
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_file_posix_io tests/test_file_posix_io.c persistence/qihse_file_posix.c
	./tests/test_file_posix_io

test-repl-close-failure:
	$(CC) $(CFLAGS) -UNDEBUG -Dclose=qihse_test_close -c \
	    src/tractable/qihse_wal.c -o tests/test_repl_close_wal.o
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_repl_close_failure \
	    tests/test_repl_close_failure.c src/spinnaker/qihse_repl.c \
	    tests/test_repl_close_wal.o -pthread
	./tests/test_repl_close_failure

.PHONY: test-repl-io-alloc test-vector-wal-admission
test-repl-io-alloc:
	$(CC) $(CFLAGS) -UNDEBUG -Dsend=qihse_test_send \
	    -Drealloc=qihse_test_realloc -Dstrdup=qihse_test_strdup \
	    -c src/spinnaker/qihse_repl.c -o tests/test_repl_io_impl.o
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_repl_io_alloc \
	    tests/test_repl_io_alloc.c tests/test_repl_io_impl.o \
	    src/tractable/qihse_wal.c -pthread
	./tests/test_repl_io_alloc

test-vector-wal-admission: lib
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic \
	    -Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc \
	    -Wl,--wrap=qihse_ctr_read_section_alloc,--wrap=qihse_ctr_wal_truncate \
	    -o tests/test_vector_wal_admission tests/test_vector_wal_admission.c \
	    src/broad_oak/qihse_vector_db.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_vector_wal_admission

test-serial: test-repl-io-alloc test-vector-wal-admission

.PHONY: test-resp-raw-vector-tenant
test-resp-raw-vector-tenant: lib
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic \
	    -Wl,--wrap=qihse_resp_engine_handle_legacy \
	    -o tests/test_resp_raw_vector_tenant tests/test_resp_raw_vector_tenant.c \
	    src/spinnaker/qihse_resp_wire.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_resp_raw_vector_tenant

test-serial: test-resp-raw-vector-tenant

.PHONY: test-vector-adapter-concurrency
test-vector-adapter-concurrency: lib
	$(CC) $(CFLAGS) -UNDEBUG -DQIHSE_UWP_TESTING -Wl,--export-dynamic \
	    -o tests/test_vector_adapter_concurrency tests/test_vector_adapter_concurrency.c \
	    src/spinnaker/qihse_uwp.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_vector_adapter_concurrency

test-serial: test-vector-adapter-concurrency

.PHONY: test-container-create-sync test-vector-spill-recovery test-resp-wire-framing
test-container-create-sync: lib
	$(CC) $(CFLAGS) -UNDEBUG -Dfsync=qihse_test_fsync \
	    -c persistence/qihse_container.c -o tests/test_container_create_sync_impl.o
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic \
	    -o tests/test_container_create_sync tests/test_container_create_sync.c \
	    tests/test_container_create_sync_impl.o -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_container_create_sync

test-vector-spill-recovery: lib
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic \
	    -Wl,--wrap=qihse_file_pread_exact,--wrap=qihse_ctr_open_write \
	    -o tests/test_vector_spill_recovery tests/test_vector_spill_recovery.c \
	    src/broad_oak/qihse_vector_db.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_vector_spill_recovery

test-resp-wire-framing: lib
	@mkdir -p build && chmod 0700 build
	$(CC) $(CFLAGS) -UNDEBUG -DQIHSE_RESP_WIRE_TESTING -Wl,--export-dynamic \
	    -Wl,--wrap=qihse_resp_engine_handle_legacy \
	    -o tests/test_resp_wire_framing tests/test_resp_wire_framing.c \
	    src/spinnaker/qihse_resp_wire.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_resp_wire_framing

test-serial: test-container-create-sync test-vector-spill-recovery test-resp-wire-framing

.PHONY: test-container-wal-recovery
test-container-wal-recovery: lib
	$(CC) $(CFLAGS) -UNDEBUG -Dfsync=qihse_test_fsync \
	    -c persistence/qihse_container.c -o tests/test_container_wal_recovery_impl.o
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic \
	    -Wl,--wrap=pwrite,--wrap=ftruncate,--wrap=rename \
	    -o tests/test_container_wal_recovery_v2 tests/test_container_wal_recovery_v2.c \
	    tests/test_container_wal_recovery_impl.o -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_container_wal_recovery_v2

test-serial: test-container-wal-recovery

.PHONY: test-ownership-journal-write-status
test-ownership-journal-write-status: lib
	$(CC) $(CFLAGS) -UNDEBUG -DQIHSE_OWNERSHIP_JOURNAL_TEST_WRAP_FSYNC \
	    -Wl,--export-dynamic -Wl,--wrap=fsync \
	    -o tests/test_ownership_journal_write_status tests/test_ownership_journal.c \
	    src/spinnaker/qihse_cluster_ownership_journal.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_ownership_journal_write_status

test-serial: test-ownership-journal-write-status

.PHONY: test-protocol-io-failures
test-protocol-io-failures: lib
	$(CC) $(CFLAGS) -UNDEBUG -DQIHSE_PROTOCOL_IO_TESTING -Wl,--export-dynamic \
	    -Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=send,--wrap=SSL_write \
	    -o tests/test_protocol_io_failures tests/test_protocol_io_failures.c \
	    src/spinnaker/qihse_bolt.c src/spinnaker/qihse_pg_wire.c \
	    -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_protocol_io_failures

test-serial: test-protocol-io-failures

.PHONY: test-mongo-bson-builder
test-mongo-bson-builder: lib
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic \
	    -Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc \
	    -o tests/test_mongo_bson_builder tests/test_mongo_bson_builder.c \
	    src/spinnaker/qihse_mongo_wire.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_mongo_bson_builder

test-serial: test-mongo-bson-builder

.PHONY: test-vector-derived-lifecycle
test-vector-derived-lifecycle: lib
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_vector_derived_lifecycle \
	    tests/test_vector_derived_lifecycle.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_vector_derived_lifecycle

test-serial: test-vector-derived-lifecycle

.PHONY: test-hnsw-allocation-failures
test-hnsw-allocation-failures: lib
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic \
	    -Wl,--wrap=malloc,--wrap=posix_memalign \
	    -o tests/test_hnsw_allocation_failure tests/test_hnsw_allocation_failure.c \
	    src/broad_oak/qihse_hnsw.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_hnsw_allocation_failure
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic -Wl,--wrap=posix_memalign \
	    -o tests/test_vector_graph_build_allocation_failure \
	    tests/test_vector_graph_build_allocation_failure.c \
	    src/broad_oak/qihse_vector_db.c src/broad_oak/qihse_hnsw.c \
	    -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_vector_graph_build_allocation_failure

test-serial: test-hnsw-allocation-failures

.PHONY: test-kv-compaction-recovery
test-kv-compaction-recovery: lib
	@mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic -Wl,--wrap=unlink,--wrap=fsync \
	    -o tests/test_kv_compaction_unlink_failure tests/test_kv_compaction_unlink_failure.c \
	    src/black_hole/qihse_kv_store.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_kv_compaction_unlink_failure
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_kv_compaction_corrupt_input \
	    tests/test_kv_compaction_corrupt_input.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_kv_compaction_corrupt_input
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--export-dynamic \
	    -o tests/test_kv_degraded_read_recovery tests/test_kv_degraded_read_recovery.c \
	    -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_kv_degraded_read_recovery

test-serial: test-kv-compaction-recovery

test-backup-merge-concurrent: lib
	$(CC) $(CFLAGS) -UNDEBUG -DQIHSE_BACKUP_TEST -Wl,--export-dynamic \
	    -o tests/test_backup_merge_concurrent tests/test_backup_merge_concurrent.c \
	    src/tractable/qihse_backup.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_backup_merge_concurrent

test-sql-delete-failures: lib
	$(CC) $(CFLAGS) -UNDEBUG -DQIHSE_TABLE_STORE_TESTING -Wl,--export-dynamic \
	    -o tests/test_table_delete_failures tests/test_table_store_txn.c \
	    src/tractable/qihse_table_store.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_table_delete_failures
	$(CC) $(CFLAGS) -UNDEBUG -DQIHSE_TABLE_STORE_TESTING -Wl,--export-dynamic \
	    -o tests/test_sql_delete_failures tests/test_sql_dml_exec.c \
	    src/tractable/qihse_table_store.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_sql_delete_failures

test-serial: test-arena-bounds test-mvcc-gc-failure test-file-posix-io test-backup-merge-concurrent test-sql-delete-failures test-repl-close-failure

# MVCC delete semantics in both directions: a committed DELETE hides the row
# whatever aborted writers preceded it, and it hides nothing a reader of an
# older snapshot, or of a version the deleter could not see, is entitled to.
test-mvcc-delete: lib
	$(CC) $(CFLAGS) -o tests/test_mvcc_delete tests/test_mvcc_delete.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_mvcc_delete

test-indexes: lib
	$(CC) $(CFLAGS) -o tests/test_indexes tests/test_indexes.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_indexes

test-sql-completeness: lib
	$(CC) $(CFLAGS) -o tests/test_sql_completeness tests/test_sql_completeness.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_sql_completeness

# W5.1 optimizer governance: shadow A/B evaluation of a candidate plan with
# the safety constraints named in code (regression bound, minimum sample size,
# result equivalence, journal required, anti-oscillation, proven improvement),
# automatic rollback inside the observation path, and every switch/rollback
# persisted to an event-stream journal.  The case that matters is the rollback:
# it asserts the violation is DETECTED and the incumbent plan is RESTORED
# without an operator, and then reads the SWITCH and ROLLBACK records back out
# of the journal with the evidence they rested on.
test-optimizer-governance: lib
	$(CC) $(CFLAGS) -o tests/test_optimizer_governance tests/test_optimizer_governance.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_optimizer_governance

# UPDATE/DELETE execution against the mutable table store, including the
# zero-condition DELETE guard (a DELETE whose WHERE parsed to nothing must
# refuse, never match-all).
test-sql-dml-exec: lib
	$(CC) $(CFLAGS) -o tests/test_sql_dml_exec tests/test_sql_dml_exec.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_sql_dml_exec

test-table-store-txn: lib
	$(CC) $(CFLAGS) -o tests/test_table_store_txn tests/test_table_store_txn.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_table_store_txn

test-table-store-crash: lib
	$(CC) $(CFLAGS) -o tests/test_table_store_crash tests/test_table_store_crash.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_table_store_crash

test-bolt: lib
	$(CC) $(CFLAGS) -o tests/test_bolt tests/test_bolt.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_bolt

# MongoDB wire adapter: BSON framing (spec-conformant nested documents,
# declared lengths validated against the bytes present), the catalog, command
# dispatch and the TCP server (OP_MSG + legacy OP_QUERY/OP_REPLY).
test-mongo-wire: lib
	$(CC) $(CFLAGS) -o tests/test_mongo_wire tests/test_mongo_wire.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_mongo_wire

# AGENTS.md invariant 3: the negative authorization test for the MongoDB wire
# adapter.  A low-clearance principal (classification 91, no SCI) must be
# denied every access form — query, direct-ID, enumeration, aggregate, update,
# delete, drop, handle materialisation, NULL context, forged labels, and the
# same over a real socket — with no protected payload byte in any reply.
.PHONY: test-rust-mongo-negative-bin
test-rust-mongo-negative-bin:
	cargo build --locked --offline --manifest-path sdks/rust/Cargo.toml --bin mongo_negative --jobs 60

test-mongo-wire-security: lib test-rust-mongo-negative-bin
	$(CC) $(CFLAGS) -o tests/test_mongo_wire_security tests/test_mongo_wire_security.c -L. -lqihse $(LDFLAGS)
	QIHSE_RUST_MONGO_NEGATIVE_BIN=sdks/rust/target/debug/mongo_negative LD_LIBRARY_PATH=. ./tests/test_mongo_wire_security

test-repl: lib
	$(CC) $(CFLAGS) -o tests/test_repl tests/test_repl.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_repl

test-phase-c: lib
	$(CC) $(CFLAGS) -o tests/test_phase_c tests/test_phase_c.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_phase_c

# W5.2 telemetry expansion: label-bounded families (query type, engine
# backend), per-query-type latency histograms, error counters, cluster/
# replication status, memory/index gauges and XDP counters — all rendered by
# the existing METRICS.RENDER.  Asserts the counters MOVE on the event, and
# that an undeclared label value creates no series.
test-metrics-w52: lib
	$(CC) $(CFLAGS) -o tests/test_metrics_w52_telemetry tests/test_metrics_w52_telemetry.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_metrics_w52_telemetry

# Parallel query: the scan really partitions the KV keyspace, the aggregate
# really aggregates, the hash join really joins, a join that cannot have
# matched anything is refused instead of reporting 0 rows, a refused
# pthread_create fails the operation, and a context with no user bound sees
# unclassified rows only.
test-parallel-query: lib
	$(CC) $(CFLAGS) -o tests/test_parallel_query tests/test_parallel_query.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_parallel_query

test-cluster-slot: lib
	$(CC) $(CFLAGS) -o tests/test_cluster_slot tests/test_cluster_slot.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_cluster_slot

test-cluster-numa: lib
	$(CC) $(CFLAGS) -o tests/test_cluster_numa tests/test_cluster_numa.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_cluster_numa

test-resp-cluster: lib
	$(CC) $(CFLAGS) -o tests/test_resp_cluster tests/test_resp_cluster.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_resp_cluster

test-resp-pubsub: lib
	$(CC) $(CFLAGS) -o tests/test_resp_pubsub tests/test_resp_pubsub.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_resp_pubsub

test-cluster-bus: lib
	$(CC) $(CFLAGS) -o tests/test_cluster_bus tests/test_cluster_bus.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_cluster_bus

test-cluster-failover: lib
	$(CC) $(CFLAGS) -o tests/test_cluster_failover tests/test_cluster_failover.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_cluster_failover

.PHONY: test-cluster-failover-unproven
test-cluster-failover-unproven: lib
	$(CC) $(CFLAGS) -o tests/test_cluster_failover_unproven tests/test_cluster_failover_unproven.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_cluster_failover_unproven

test-serial: test-cluster-failover-unproven

.PHONY: test-cluster-maintenance test-cluster-maintenance-resp
test-serial: test-cluster-maintenance test-cluster-maintenance-resp
test-serial: test-slot-migration-auth test-ownership-journal test-ownership-abort-replay
test-serial: test-document-store-user

.PHONY: test-document-store-user
test-document-store-user: lib
	$(CC) $(CFLAGS) -o tests/test_document_store_user tests/test_document_store_user.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_document_store_user

test-cluster-maintenance: lib
	$(CC) $(CFLAGS) -o tests/test_cluster_maintenance tests/test_cluster_maintenance.c src/spinnaker/qihse_cluster_maintenance.c -pthread $(LDFLAGS)
	LD_LIBRARY_PATH=".$${LD_LIBRARY_PATH:+:$$LD_LIBRARY_PATH}" ./tests/test_cluster_maintenance

test-cluster-maintenance-resp: lib
	$(CC) $(CFLAGS) -o tests/test_cluster_maintenance_resp tests/test_cluster_maintenance_resp.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_cluster_maintenance_resp

test-af-xdp-resp: lib
	$(CC) $(CFLAGS) -o tests/test_af_xdp_resp tests/test_af_xdp_resp.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_af_xdp_resp

test-af-xdp-keystone-ingest: lib
	$(CC) $(CFLAGS) -o tests/test_af_xdp_keystone_ingest tests/test_af_xdp_keystone_ingest.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_af_xdp_keystone_ingest

test-guard-throttle: lib
	$(CC) $(CFLAGS) -o tests/test_guard_throttle tests/test_guard_throttle.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_guard_throttle

test-cluster-scatter: lib
	$(CC) $(CFLAGS) -o tests/test_cluster_scatter tests/test_cluster_scatter.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_cluster_scatter

test-dist-planner: lib
	$(CC) $(CFLAGS) -o tests/test_dist_planner tests/test_dist_planner.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_dist_planner

test-dist-planner-hardware: lib
	$(CC) $(CFLAGS) -o tests/test_dist_planner_hardware tests/test_dist_planner_hardware.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_dist_planner_hardware

test-task-queue: lib
	$(CC) $(CFLAGS) -o tests/test_task_queue tests/test_task_queue.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_task_queue

test-task-worker: lib
	$(CC) $(CFLAGS) -o tests/test_task_worker tests/test_task_worker.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_task_worker

test-task-scheduler: lib
	$(CC) $(CFLAGS) -o tests/test_task_scheduler tests/test_task_scheduler.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_task_scheduler

test-task-resp: lib
	$(CC) $(CFLAGS) -o tests/test_task_resp tests/test_task_resp.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_task_resp

test-task-context-auth: lib
	$(CC) $(CFLAGS) -DQIHSE_TEST_RESP -o tests/test_task_context_auth tests/test_task_context_auth.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_task_context_auth

test-task: test-task-queue test-task-worker test-task-scheduler test-task-resp test-task-context-auth

test-cluster-rebalance: lib
	$(CC) $(CFLAGS) -o tests/test_cluster_rebalance tests/test_cluster_rebalance.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_cluster_rebalance

test-pg-wire-cluster: lib
	$(CC) $(CFLAGS) -o tests/test_pg_wire_cluster tests/test_pg_wire_cluster.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_pg_wire_cluster

.PHONY: test-pg-wire-txn
test-pg-wire-txn: lib
	$(CC) $(CFLAGS) -o tests/test_pg_wire_txn tests/test_pg_wire_txn.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_pg_wire_txn

test-python-pg-sdk:
	PYTHONPATH=sdks/python python3 -m unittest -v test_qihse_pg_transactions

test-keystone-qihse: lib
	$(CC) $(CFLAGS) -o tests/test_keystone_qihse_integration tests/test_keystone_qihse_integration.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_keystone_qihse_integration

test-hnsw-anchor-seeding: lib
	$(CC) $(CFLAGS) -o tests/test_hnsw_anchor_seeding tests/test_hnsw_anchor_seeding.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_hnsw_anchor_seeding

test-pqc-handshake: lib cluster-daemon
	$(CC) $(CFLAGS) -o tests/test_pqc_handshake tests/test_pqc_handshake.c -L. -lqihse $(LDFLAGS)
	@status=0; LD_LIBRARY_PATH=. ./tests/test_pqc_handshake || status=$$?; \
		rm -f tests/test_pqc_handshake; exit $$status

test-kv-read-integrity: lib
	$(CC) $(CFLAGS) -o tests/test_kv_read_integrity tests/test_kv_read_integrity.c -L. -lqihse $(LDFLAGS)
	rm -f qihse_integrity.chain*
	@status=0; LD_LIBRARY_PATH=. ./tests/test_kv_read_integrity || status=$$?; \
		rm -f tests/test_kv_read_integrity; exit $$status

test-audit-context-probe: lib
	$(CC) $(CFLAGS) -o tests/test_audit_context_probe tests/test_audit_context_probe.c -L. -lqihse $(LDFLAGS)
	@status=0; LD_LIBRARY_PATH=. ./tests/test_audit_context_probe || status=$$?; \
		rm -f tests/test_audit_context_probe; exit $$status

test-kv-compaction: lib
	$(CC) $(CFLAGS) -DQIHSE_AIMEM_DURABILITY_TEST -o tests/test_kv_compaction tests/test_kv_compaction.c -L. -lqihse $(LDFLAGS)
	@status=0; LD_LIBRARY_PATH=. ./tests/test_kv_compaction || status=$$?; \
		rm -f tests/test_kv_compaction; exit $$status

test-bytecode: lib
	$(CC) $(CFLAGS) -o tests/test_bytecode tests/test_bytecode.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_bytecode

test-qql-parser: lib
	$(CC) $(CFLAGS) -o tests/test_qql_parser tests/test_qql_parser.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_qql_parser

test-document-store: lib
	$(CC) $(CFLAGS) -o tests/test_document_store tests/test_document_store.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_document_store

test-column-store: lib
	$(CC) $(CFLAGS) -o tests/test_column_store tests/test_column_store.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_column_store

test-fts-engine: lib
	$(CC) $(CFLAGS) -o tests/test_fts_engine tests/test_fts_engine.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_fts_engine

test-neural-fts-fusion: lib
	$(CC) $(CFLAGS) -o tests/test_neural_fts_fusion tests/test_neural_fts_fusion.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_neural_fts_fusion

test-fts-persistence-auth: lib
	$(CC) $(CFLAGS) -o tests/test_fts_persistence_auth tests/test_fts_persistence_auth.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_fts_persistence_auth

test-e2e: lib
	$(CC) $(CFLAGS) -o tests/test_qihse_e2e tests/test_qihse_e2e.c -L. -lqihse $(LDFLAGS)
	rm -f qihse_integrity.chain*
	LD_LIBRARY_PATH=. ./tests/test_qihse_e2e

test-omni: lib
	$(CC) $(CFLAGS) -o tests/test_qihse_omni tests/test_qihse_omni.c -L. -lqihse $(LDFLAGS)
	rm -f qihse_integrity.chain*
	LD_LIBRARY_PATH=. ./tests/test_qihse_omni

test-apt41:
	$(CC) $(CFLAGS) -fsanitize=address,undefined -g -fno-omit-frame-pointer -o tests/apt41_fuzzer tests/apt41_fuzzer.c -L. -lqihse $(LDFLAGS)
	ASAN_OPTIONS=detect_leaks=1 LD_LIBRARY_PATH=. ./tests/apt41_fuzzer

test-apt41-qql: lib
	$(CC) $(CFLAGS) -fsanitize=address,undefined -g -fno-omit-frame-pointer -o tests/apt41_qql_fuzzer tests/apt41_qql_fuzzer.c -L. -lqihse $(LDFLAGS)
	ASAN_OPTIONS=detect_leaks=1 LD_LIBRARY_PATH=. ./tests/apt41_qql_fuzzer

test-pq: lib
	$(CC) $(CFLAGS) -o tests/test_qihse_pq tests/test_qihse_pq.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_qihse_pq

test-quantization: lib
	$(CC) $(CFLAGS) -o tests/test_quantization tests/test_quantization.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_quantization

test-timeseries: lib
	$(CC) $(CFLAGS) -o tests/test_timeseries tests/test_timeseries.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_timeseries

test-column-tsdb-anchor: lib
	$(CC) $(CFLAGS) -o tests/test_column_tsdb_anchor tests/test_column_tsdb_anchor.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_column_tsdb_anchor

test-event-stream: lib
	$(CC) $(CFLAGS) -o tests/test_event_stream tests/qihse_event_stream_test.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_event_stream

.PHONY: test-python-event-stream-batch test-python-kv-durable-batch
test-python-event-stream-batch: lib
	@mkdir -p build && chmod 0700 build
	@set -e; umask 077; work=$$(mktemp -d ./build/python-event-stream-XXXXXX); \
	  trap 'rm -rf -- "$$work"' EXIT HUP INT TERM; \
	  QIHSE_FIPS_MODE=disabled QIHSE_DATA_DIR="$$work" \
	  QIHSE_EVENT_STREAM_TEST_DIR="$$work" LD_LIBRARY_PATH=. PYTHONPATH=python \
	  python3 tests/test_python_event_stream_batch.py

test-serial: test-python-event-stream-batch

test-python-kv-durable-batch: lib
	@mkdir -p build && chmod 0700 build
	@set -e; umask 077; work=$$(mktemp -d ./build/python-kv-batch-XXXXXX); \
	  trap 'rm -rf -- "$$work"' EXIT HUP INT TERM; \
	  QIHSE_FIPS_MODE=disabled QIHSE_DATA_DIR="$$work" LD_LIBRARY_PATH=. PYTHONPATH=python \
	  python3 tests/test_python_kv_durable_batch.py

test-serial: test-python-kv-durable-batch

test-routing-persistence: lib
	$(CC) $(CFLAGS) -o tests/test_routing_persistence tests/qihse_routing_persistence_test.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_routing_persistence

test-pqc: lib
	$(CC) $(CFLAGS) -o tests/test_pqc_e2e tests/test_pqc_e2e.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. QIHSE_ENABLE_PQC=1 ./tests/test_pqc_e2e

.PHONY: test-distance-dispatch test-exact-search-parity
test-serial: test-distance-dispatch test-exact-search-parity

test-distance-dispatch:
	$(CC) $(CFLAGS) -o tests/test_distance_dispatch \
	    tests/test_distance_dispatch.c backends/cpu/qihse_cpu_distance.c \
	    backends/cpu/qihse_cpu_detect.c -lm -pthread
	./tests/test_distance_dispatch

test-exact-search-parity: lib
	$(CC) $(CFLAGS) -o tests/test_exact_search_parity \
	    tests/test_exact_search_parity.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_exact_search_parity

test-trinary-codec:
	$(CC) $(CFLAGS) -o tests/qihse_trinary_codec_test \
	    tests/qihse_trinary_codec_test.c \
	    codecs/qihse_trinary_tryte_codec.c \
	    $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/qihse_trinary_codec_test

test-memory-planner: lib
	$(CC) $(CFLAGS) -o tests/qihse_memory_planner_test \
	    tests/qihse_memory_planner_test.c \
	    -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/qihse_memory_planner_test

test-e2e-memory-planner: lib
	$(CC) $(CFLAGS) -o tests/test_memory_planner \
	    tests/test_memory_planner.c \
	    -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_memory_planner

test-memory-topology-probe: lib
	$(CC) $(CFLAGS) -o tests/qihse_memory_topology_probe_test \
	    tests/qihse_memory_topology_probe_test.c \
	    -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/qihse_memory_topology_probe_test

test-memory-planner-trace: lib
	$(CC) $(CFLAGS) -o tests/qihse_memory_planner_trace_test \
	    tests/qihse_memory_planner_trace_test.c \
	    -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/qihse_memory_planner_trace_test

test-memory-allocation-policy: lib
	$(CC) $(CFLAGS) -o tests/qihse_memory_allocation_policy_test \
	    tests/qihse_memory_allocation_policy_test.c \
	    -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/qihse_memory_allocation_policy_test

test-memory-coherence: lib
	$(CC) $(CFLAGS) -o tests/qihse_memory_coherence_test \
	    tests/qihse_memory_coherence_test.c \
	    -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/qihse_memory_coherence_test

test-memory-migration-policy: lib
	$(CC) $(CFLAGS) -o tests/qihse_memory_migration_policy_test \
	    tests/qihse_memory_migration_policy_test.c \
	    -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/qihse_memory_migration_policy_test

test-memory-migration: lib
	$(CC) $(CFLAGS) -o tests/qihse_memory_migration_test \
	    tests/qihse_memory_migration_test.c \
	    -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/qihse_memory_migration_test

test-memory-device-placement: lib
	$(CC) $(CFLAGS) -o tests/qihse_memory_device_placement_test \
	    tests/qihse_memory_device_placement_test.c \
	    -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/qihse_memory_device_placement_test

test-memory-migration-backend: lib
	$(CC) $(CFLAGS) -o tests/qihse_memory_migration_backend_test \
	    tests/qihse_memory_migration_backend_test.c \
	    -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/qihse_memory_migration_backend_test

test-memory-migration-scheduler: lib
	$(CC) $(CFLAGS) -o tests/qihse_memory_migration_scheduler_test \
	    tests/qihse_memory_migration_scheduler_test.c \
	    -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/qihse_memory_migration_scheduler_test

test-all-isa:
	$(CC) $(CFLAGS) -o tests/test_all_isa tests/test_all_isa.c $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_all_isa

test-vnni-bench:
	$(CC) $(CFLAGS) -o tests/test_vnni_bench tests/test_vnni_bench.c \
		-L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_vnni_bench

test-vnni-only:
ifeq ($(QIHSE_ENABLE_AVX_VNNI),1)
	$(CC) $(CFLAGS) -mavx2 -mfma -mavxvnni -o tests/test_vnni_only tests/test_vnni_only.c $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_vnni_only
else
	@echo "SKIP test-vnni-only (AVX-VNNI): host CPU does not advertise the required ISA"
endif

test-avx2-only:
	$(CC) $(CFLAGS) -mavx2 -mfma -o tests/test_avx2_only tests/test_avx2_only.c $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_avx2_only

test-avx512-direct:
ifeq ($(QIHSE_ENABLE_AVX512),1)
	$(CC) $(CFLAGS) -mavx512f -mavx512dq -mavx512bw -mavx512vl -mfma -o tests/test_avx512_direct tests/test_avx512_direct.c $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_avx512_direct
else
	@echo "SKIP test-avx512-direct (AVX-512F): host CPU does not advertise the required ISA"
endif

test-amx-only:
ifeq ($(QIHSE_ENABLE_AMX),1)
	$(CC) $(CFLAGS) -mamx-tile -mamx-int8 -mamx-bf16 -o tests/test_amx_only tests/test_amx_only.c $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_amx_only
else
	@echo "SKIP test-amx-only (AMX): host CPU does not advertise the required ISA"
endif

test-direct-execution:
	$(CC) $(CFLAGS) -o tests/test_direct_execution tests/test_direct_execution.c $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_direct_execution

test-simple-exec:
	$(CC) $(CFLAGS) -mavx2 -mavx512f -mavx512dq -mavx512bw -mavx512vl -mfma -mamx-tile -mamx-int8 -mamx-bf16 -o tests/test_simple_exec tests/test_simple_exec.c $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_simple_exec

bench-cluster-crc: lib
	$(CC) $(CFLAGS) -o benchmarks/qihse_cluster_crc_bench benchmarks/qihse_cluster_crc_bench.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./benchmarks/qihse_cluster_crc_bench

bench-micro: lib
	$(CC) $(CFLAGS) -o benchmarks/qihse_micro_bench \
		benchmarks/qihse_micro_bench.c \
		-L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./benchmarks/qihse_micro_bench

bench-memory-hierarchy: lib
	$(CC) $(CFLAGS) -o benchmarks/qihse_memory_hierarchy_bench \
		benchmarks/qihse_memory_hierarchy_bench.c \
		-L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./benchmarks/qihse_memory_hierarchy_bench

bench-hotpath: lib qihse_vfs.so
	$(CC) $(CFLAGS) -o benchmarks/qihse_system_hotpath_bench \
		benchmarks/qihse_system_hotpath_bench.c ./qihse_vfs.so \
		-L. -lqihse $(LDFLAGS) -Wl,-rpath,'$$ORIGIN/..'
	LD_LIBRARY_PATH=. ./benchmarks/qihse_system_hotpath_bench

bench-keystone-integrated: lib
	$(CC) $(CFLAGS) -o benchmarks/qihse_keystone_integrated_bench \
		benchmarks/qihse_keystone_integrated_bench.c \
		-L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./benchmarks/qihse_keystone_integrated_bench

benchmark: validate-reference-workflow

dev-setup:
	@echo "Checking required toolchain..."
	@command -v gcc >/dev/null || { echo "Missing gcc"; exit 1; }
	@command -v make >/dev/null || { echo "Missing make"; exit 1; }
	@command -v python3 >/dev/null || { echo "Missing python3"; exit 1; }
	@echo "Optional: install rust/oneAPI/CUDA/OpenVINO manually based on workload targets."
	@echo "Use sudo for optional OS package install (intel-oneapi-basekit, libopenvino-dev, cuda)."

docs:
	@echo "No generated docs build target exists yet; docs are maintained in markdown under docs/."
	@echo "Use 'find docs -name \"*.md\" | wc -l' to inspect documentation files."

# The API-surface table in docs/API_REFERENCE.md is generated from the headers.
.PHONY: test-build-verification docs-api-counts test-docs-api-counts
test-build-verification:
	@python3 tests/test_build_verification.py
docs-api-counts: lib
	@python3 scripts/api_surface_counts.py --write

test-docs-api-counts: lib
	@python3 scripts/api_surface_counts.py --check

bench-trinary-codec:
	$(CC) $(CFLAGS) -o /tmp/qihse_trinary_candidate_bench \
	    benchmarks/qihse_trinary_candidate_bench.c \
	    codecs/qihse_trinary_tryte_codec.c \
	    $(LDFLAGS)
	/tmp/qihse_trinary_candidate_bench

bench-trinary-db-candidate: lib
	$(CC) $(CFLAGS) -o /tmp/qihse_trinary_db_candidate_bench \
	    benchmarks/qihse_trinary_db_candidate_bench.c \
	    -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. /tmp/qihse_trinary_db_candidate_bench

bench-trinary-search-path: lib
	$(CC) $(CFLAGS) -o /tmp/qihse_trinary_search_path_bench \
	    benchmarks/qihse_trinary_db_candidate_bench.c \
	    -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. /tmp/qihse_trinary_search_path_bench
	QIHSE_BENCH_DATASET=banded LD_LIBRARY_PATH=. /tmp/qihse_trinary_search_path_bench
	QIHSE_BENCH_DATASET=weighted LD_LIBRARY_PATH=. /tmp/qihse_trinary_search_path_bench
	QIHSE_BENCH_DATASET=magnitude_skew LD_LIBRARY_PATH=. /tmp/qihse_trinary_search_path_bench
	QIHSE_BENCH_DATASET=near_tie LD_LIBRARY_PATH=. /tmp/qihse_trinary_search_path_bench

bench-trinary-search-sweep: lib
	$(CC) $(CFLAGS) -o /tmp/qihse_trinary_search_path_bench \
	    benchmarks/qihse_trinary_db_candidate_bench.c \
	    -L. -lqihse $(LDFLAGS)
	QIHSE_BENCH_SWEEP=1 LD_LIBRARY_PATH=. /tmp/qihse_trinary_search_path_bench
	QIHSE_BENCH_SWEEP=1 QIHSE_BENCH_DATASET=banded LD_LIBRARY_PATH=. /tmp/qihse_trinary_search_path_bench
	QIHSE_BENCH_SWEEP=1 QIHSE_BENCH_DATASET=weighted LD_LIBRARY_PATH=. /tmp/qihse_trinary_search_path_bench
	QIHSE_BENCH_SWEEP=1 QIHSE_BENCH_DATASET=magnitude_skew LD_LIBRARY_PATH=. /tmp/qihse_trinary_search_path_bench
	QIHSE_BENCH_SWEEP=1 QIHSE_BENCH_DATASET=near_tie LD_LIBRARY_PATH=. /tmp/qihse_trinary_search_path_bench

bench-trinary-random-sweep: lib
	./scripts/run-trinary-random-sweep.sh \
	  --iterations $(QIHSE_TRINARY_SWEEP_ITERS) \
	  --iters-per-pass $(QIHSE_TRINARY_SWEEP_BENCH_ITERS) \
	  --output-dir $(QIHSE_TRINARY_SWEEP_OUTPUT_DIR) \
	  $(if $(QIHSE_TRINARY_SWEEP_SEED),--seed $(QIHSE_TRINARY_SWEEP_SEED),)

bench-trinary-weighted-sweep: lib
	$(CC) $(CFLAGS) -o /tmp/qihse_trinary_search_path_bench \
	    benchmarks/qihse_trinary_db_candidate_bench.c \
	    -L. -lqihse $(LDFLAGS)
	QIHSE_BENCH_SWEEP=1 QIHSE_BENCH_TRINARY_SCORE=weighted LD_LIBRARY_PATH=. /tmp/qihse_trinary_search_path_bench
	QIHSE_BENCH_SWEEP=1 QIHSE_BENCH_TRINARY_SCORE=weighted QIHSE_BENCH_DATASET=banded LD_LIBRARY_PATH=. /tmp/qihse_trinary_search_path_bench
	QIHSE_BENCH_SWEEP=1 QIHSE_BENCH_TRINARY_SCORE=weighted QIHSE_BENCH_DATASET=weighted LD_LIBRARY_PATH=. /tmp/qihse_trinary_search_path_bench
	QIHSE_BENCH_SWEEP=1 QIHSE_BENCH_TRINARY_SCORE=weighted QIHSE_BENCH_DATASET=magnitude_skew LD_LIBRARY_PATH=. /tmp/qihse_trinary_search_path_bench
	QIHSE_BENCH_SWEEP=1 QIHSE_BENCH_TRINARY_SCORE=weighted QIHSE_BENCH_DATASET=near_tie LD_LIBRARY_PATH=. /tmp/qihse_trinary_search_path_bench

bench-trinary-magnitude-sweep: lib
	$(CC) $(CFLAGS) -o /tmp/qihse_trinary_search_path_bench \
	    benchmarks/qihse_trinary_db_candidate_bench.c \
	    -L. -lqihse $(LDFLAGS)
	QIHSE_BENCH_SWEEP=1 QIHSE_BENCH_TRINARY_SCORE=magnitude LD_LIBRARY_PATH=. /tmp/qihse_trinary_search_path_bench
	QIHSE_BENCH_SWEEP=1 QIHSE_BENCH_TRINARY_SCORE=magnitude QIHSE_BENCH_DATASET=banded LD_LIBRARY_PATH=. /tmp/qihse_trinary_search_path_bench
	QIHSE_BENCH_SWEEP=1 QIHSE_BENCH_TRINARY_SCORE=magnitude QIHSE_BENCH_DATASET=weighted LD_LIBRARY_PATH=. /tmp/qihse_trinary_search_path_bench
	QIHSE_BENCH_SWEEP=1 QIHSE_BENCH_TRINARY_SCORE=magnitude QIHSE_BENCH_DATASET=magnitude_skew LD_LIBRARY_PATH=. /tmp/qihse_trinary_search_path_bench
	QIHSE_BENCH_SWEEP=1 QIHSE_BENCH_TRINARY_SCORE=magnitude QIHSE_BENCH_DATASET=near_tie LD_LIBRARY_PATH=. /tmp/qihse_trinary_search_path_bench

bench-reference-workloads:
	python3 benchmarks/scripts/qihse_reference_workloads.py --root . --plan

bench-reference-runner-smoke: lib
	python3 benchmarks/scripts/qihse_reference_runner_smoke.py --root .

sample-vxug-pdf-workload:
	@PDF_PATH="$(VXUG_PDF)"; \
	if [ -z "$${PDF_PATH}" ] || [ ! -f "$${PDF_PATH}" ]; then \
		if [ ! -d "$(VXUG_PDF_REPO)" ]; then \
		  echo "Cloning VXUG papers repository to $(VXUG_PDF_REPO)..."; \
		  git clone --depth 1 https://github.com/vxunderground/VXUG-Papers "$(VXUG_PDF_REPO)"; \
		fi; \
		if [ -z "$${PDF_PATH}" ]; then \
		  if [ -f "$(VXUG_PDF_REPO)/Hells Gate/HellsGate.pdf" ]; then \
		    PDF_PATH="$(VXUG_PDF_REPO)/Hells Gate/HellsGate.pdf"; \
		  fi; \
		fi; \
		if [ -z "$${PDF_PATH}" ]; then \
			PDF_PATH=$$(find "$(VXUG_PDF_REPO)" -type f -iname "HellsGate.pdf" | head -n 1); \
		fi; \
		if [ -z "$${PDF_PATH}" ]; then \
			echo "No HellsGate.pdf found under $(VXUG_PDF_REPO)"; \
			exit 1; \
		fi; \
		fi; \
	python3 benchmarks/scripts/qihse_pdf_text_sample.py --pdf "$${PDF_PATH}" --out data/vxug_pdf_sample
	python3 benchmarks/scripts/qihse_reference_workloads.py --root . --manifest benchmarks/reference_workloads.json --workload vxug-pdf-sample --inspect-files

bench-vxug-pdf-workload: lib sample-vxug-pdf-workload
	@if [ ! -f data/vxug_pdf_sample/base.f32 ] || [ ! -f data/vxug_pdf_sample/query.f32 ] || [ ! -f data/vxug_pdf_sample/ground_truth.u32 ]; then \
		echo "bench-vxug-pdf-workload failed: vxug artifacts missing in data/vxug_pdf_sample"; \
		exit 1; \
	fi
	python3 benchmarks/scripts/qihse_reference_workloads.py --root . --manifest benchmarks/reference_workloads.json --workload vxug-pdf-sample --inspect-files
	python3 benchmarks/scripts/qihse_vxug_reference_bench.py --root . --output-json results/vxug_pdf_sample/latest.json
	python3 benchmarks/scripts/qihse_reference_result_summary.py --root . --workload vxug-pdf-sample --result results/vxug_pdf_sample/latest.json

bench-reference-workload: lib
	python3 benchmarks/scripts/qihse_reference_workloads.py --root . --manifest benchmarks/reference_workloads.json --workload $(REFERENCE_WORKLOAD) --inspect-files
	python3 benchmarks/scripts/qihse_vxug_reference_bench.py --root . --workload $(REFERENCE_WORKLOAD) --output-json results/$(REFERENCE_WORKLOAD)/latest.json
	python3 benchmarks/scripts/qihse_reference_result_summary.py --root . --workload $(REFERENCE_WORKLOAD) --result results/$(REFERENCE_WORKLOAD)/latest.json

bench-sift1m-fallback-data:
	python3 benchmarks/scripts/qihse_generate_sift1m_fixture.py \
	    --out-dir $(SIFT1M_FALLBACK_DIR) \
	    --rows $(SIFT1M_FALLBACK_ROWS) \
	    --queries $(SIFT1M_FALLBACK_QUERIES) \
	    --dimensions $(SIFT1M_FALLBACK_DIMENSIONS) \
	    --top-k $(SIFT1M_FALLBACK_TOP_K) \
	    --force

bench-reference-result-summary:
	python3 benchmarks/scripts/qihse_reference_result_summary.py --root . --workload $(REFERENCE_WORKLOAD) --result results/$(REFERENCE_WORKLOAD)/latest.json

bench-sift1m-workload: lib
	@if [ -f "$(SIFT1M_BASE_DATA)" ] && [ -f "$(SIFT1M_QUERY_DATA)" ] && [ -f "$(SIFT1M_GROUND_TRUTH)" ]; then \
	  echo "Using full SIFT1M dataset from data/sift1m/"; \
	  $(MAKE) bench-reference-workload REFERENCE_WORKLOAD=sift1m; \
	else \
	  echo "SIFT1M files missing; generating lightweight deterministic fallback workload"; \
	  $(MAKE) bench-sift1m-fallback-data; \
	  $(MAKE) bench-reference-workload REFERENCE_WORKLOAD=$(SIFT1M_FALLBACK_WORKLOAD); \
	fi

calibrate-sift1m-workload: lib
	@if [ "$(SIFT1M_CALIBRATION_SCOPE)" = "full" ]; then \
	  if [ ! -f "$(SIFT1M_BASE_DATA)" ] || [ ! -f "$(SIFT1M_QUERY_DATA)" ] || [ ! -f "$(SIFT1M_GROUND_TRUTH)" ]; then \
	    echo "Full SIFT1M scope requested but required files are missing"; \
	    exit 1; \
	  fi; \
	  workload=sift1m; \
	elif [ "$(SIFT1M_CALIBRATION_SCOPE)" = "fallback" ]; then \
	  $(MAKE) bench-sift1m-fallback-data; \
	  workload=$(SIFT1M_FALLBACK_WORKLOAD); \
	else \
	  if [ -f "$(SIFT1M_BASE_DATA)" ] && [ -f "$(SIFT1M_QUERY_DATA)" ] && [ -f "$(SIFT1M_GROUND_TRUTH)" ]; then \
	    workload=sift1m; \
	  else \
	    echo "Full SIFT1M not available; using fallback workload automatically"; \
	    $(MAKE) bench-sift1m-fallback-data; \
	    workload=$(SIFT1M_FALLBACK_WORKLOAD); \
	  fi; \
	fi; \
	echo "SIFT1M calibration workload=$${workload}"; \
	$(MAKE) bench-reference-workload REFERENCE_WORKLOAD=$${workload}; \
	$(MAKE) bench-reference-result-summary REFERENCE_WORKLOAD=$${workload}; \
	python3 benchmarks/scripts/qihse_sift1m_calibration.py \
	  --root . \
	  --workload $${workload} \
	  --result results/$${workload}/latest.json

validate-reference-workflow: bench-reference-workloads bench-reference-runner-smoke bench-vxug-pdf-workload bench-sift1m-workload test-persist

upstream-pr-loop:
	python3 scripts/qihse_upstream_pr_loop.py --source-root . $(if $(UPSTREAM_ROOT),--upstream-root $(UPSTREAM_ROOT))

check: check-upstream-workflow

check-upstream-workflow:
	python3 scripts/qihse_workflow_check.py --root .

check-upstream-workflow-strict:
	python3 scripts/qihse_workflow_check.py --root . --strict-upstream

isa-info:
	@echo "=== QIHSE ISA build-time detection ==="
	@echo "  QIHSE_ENABLE_AVX      = $(QIHSE_ENABLE_AVX)"
	@echo "  QIHSE_ENABLE_F16C     = $(QIHSE_ENABLE_F16C)"
	@echo "  QIHSE_ENABLE_AESNI    = $(QIHSE_ENABLE_AESNI)"
	@echo "  QIHSE_ENABLE_PCLMUL   = $(QIHSE_ENABLE_PCLMUL)"
	@echo "  QIHSE_ENABLE_POPCNT   = $(QIHSE_ENABLE_POPCNT)"
	@echo "  QIHSE_ENABLE_RDRAND   = $(QIHSE_ENABLE_RDRAND)"
	@echo "  QIHSE_ENABLE_FSGSBASE = $(QIHSE_ENABLE_FSGSBASE)"
	@echo "  QIHSE_ENABLE_ERMS     = $(QIHSE_ENABLE_ERMS)"
	@echo "  QIHSE_ENABLE_AVX2     = $(QIHSE_ENABLE_AVX2)"
	@echo "  QIHSE_ENABLE_AVX512   = $(QIHSE_ENABLE_AVX512)"
	@echo "  QIHSE_ENABLE_AVX_VNNI = $(QIHSE_ENABLE_AVX_VNNI)"
	@echo "  QIHSE_ENABLE_AMX      = $(QIHSE_ENABLE_AMX)"
	@echo "  CC                    = $(CC)"
	@echo "  CFLAGS (ISA portion)  = $(filter -mavx% -mfma -mamx% -mfpmath% -mf16c -maes -mpclmul -mpopcnt -mrdrnd -mfsgsbase,$(CFLAGS))"

clean:
	rm -f $(OBJS) *.o libqihse.so qihse.dll qihse_benchmark qihse_benchmark_a00 \
	    qihse_keygen qihse-federation-ca qihse-cluster-daemon qihse-machine-token qihse-backup tests/test_federation_ca tests/test_aimem_legacy_inventory tests/test_federation_crl tests/test_backup_auth tests/test_backup_cli tests/test_consensus tests/test_incremental_export \
	    tests/qihse_vector_db_persistence_test tests/test_vector_native_authorization tests/qihse_trinary_codec_test \
	    tests/test_all_isa tests/test_vnni_bench tests/test_vnni_only \
	    tests/test_avx2_only tests/test_avx512_direct tests/test_amx_only \
	    tests/test_direct_execution tests/test_simple_exec tests/test_timeseries \
	    tests/test_column_tsdb_anchor tests/test_object_acl \
	    tests/test_auth_privilege_boundary tests/test_aggregate_hardened \
	    tests/test_auth_verifier_cache tests/test_auth_volume_limit \
	    tests/test_machine_auth tests/test_qkp_access_negative tests/test_slot_migration_auth tests/test_audit_rotation \
	    tests/test_uwp_regression tests/fuzz_uwp
	@echo "Clean completed"

workspace:
	@sh scripts/bootstrap-workspace.sh
	@echo "Workspace directories are ready."

workspace-clean:
	@sh scripts/bootstrap-workspace.sh --clean
	@echo "Workspace directories removed."

pristine: clean workspace-clean
	@echo "Build artifacts and workspace artifacts removed."

# Public C API roots and their local-header closure, not source/data internals.
PREFIX ?= /usr/local
PUBLIC_API_HEADERS := qihse.h qihse_math_types.h qihse_auth.h qihse_auth_maintenance.h qihse_rate_limit.h \
    qihse_hetero.h qihse_math.h qihse_instr.h qihse_search.h \
    qihse_vector_db.h qihse_uwp.h qihse_uwp_tls.h qihse_uwp_metrics.h \
    qihse_kv_store.h qihse_backup.h qihse_shared_backup.h qihse_operations.h qihse_trinary_trie.h qihse_document.h qihse_column.h \
    qihse_timeseries.h qihse_event_stream.h qihse_repl.h qihse_pooler.h \
    qihse_txn.h qihse_platform.h qihse_schema.h qihse_table_store.h \
    qihse_sql_parser.h qihse_sql_extensions.h qihse_sql_fts.h \
    qihse_sql_row_index.h qihse_uwp_sql_txn_schema.h \
    qihse_pg_wire.h qihse_cluster_slot.h qihse_crc16.h \
    qihse_clickhouse_sql.h qihse_http_api.h \
    qihse_resp_engine.h qihse_resp_wire.h qihse_resp_fts_namespace.h qihse_qkp.h qihse_resp_cluster.h \
    qihse_cluster_bus.h qihse_cluster_maintenance.h qihse_cluster_failover.h qihse_cluster_scatter.h \
    qihse_ct_codec.h qihse_ct_group_config.h qihse_cluster_ownership.h qihse_cluster_ownership_journal.h qihse_cluster_transfer.h qihse_ct_target.h \
    qihse_ct1_recovery_manifest.h qihse_ct1_disposition.h qihse_wal_checkpoint_journal.h \
    qihse_system_guard.h qihse_quota.h qihse_blob.h qihse_bundle.h \
    qihse_consensus.h qihse_consensus_blob.h qihse_consensus_blob_channel.h \
    qihse_consensus_channel.h qihse_consensus_mesh.h qihse_consensus_wire.h \
    qihse_consensus_prefix_attestation.h qihse_consensus_prefix_challenge.h \
    qihse_consensus_prefix_point_challenge.h qihse_consensus_snapshot_stage.h \
    qihse_federation.h qihse_task_queue.h qihse_task_worker.h qihse_task_scheduler.h
PUBLIC_API_TRANSITIVE_HEADERS := memory/include/qihse_uma.h \
    memory/include/qihse_memory.h orchestration/include/qihse_hetero.h \
    core/qihse_abi.h

.PHONY: install install-headers install-runtime check-runtime-deps test-public-api-install
check-runtime-deps:
	@python3 -c 'import ctypes, sys; exec("try:\n lib = ctypes.CDLL(\"libstemmer.so.0d\")\n for symbol in (\"sb_stemmer_new\", \"sb_stemmer_stem\", \"sb_stemmer_length\", \"sb_stemmer_delete\"): getattr(lib, symbol)\nexcept (OSError, AttributeError) as exc:\n sys.exit(\"Required SQL FTS dependency libstemmer.so.0d unavailable: %s. Install libstemmer0d (Debian/Ubuntu) and check the runtime loader path.\" % exc)")'

install-headers: $(addprefix include/,$(PUBLIC_API_HEADERS)) $(PUBLIC_API_TRANSITIVE_HEADERS) algorithms/qihse_anchor_search.h
	@install -d "$(DESTDIR)$(PREFIX)/include/qihse"
	@install -m 644 $(addprefix include/,$(PUBLIC_API_HEADERS)) algorithms/qihse_anchor_search.h "$(DESTDIR)$(PREFIX)/include/qihse/"
	@for h in $(PUBLIC_API_TRANSITIVE_HEADERS); do \
	    install -D -m 644 "$$h" "$(DESTDIR)$(PREFIX)/include/$$h" || exit $$?; \
	done

install-runtime: check-runtime-deps libqihse.so backup-cli admin-cli daemons
	@install -d "$(DESTDIR)$(PREFIX)/lib" "$(DESTDIR)$(PREFIX)/bin"
	@install -m 755 libqihse.so "$(DESTDIR)$(PREFIX)/lib/libqihse.so"
	@install -m 755 qihse-backup "$(DESTDIR)$(PREFIX)/bin/qihse-backup"
	@install -m 755 qihse-admin-cli "$(DESTDIR)$(PREFIX)/bin/qihse-admin-cli"
	@install -m 755 qihse-cluster-daemon "$(DESTDIR)$(PREFIX)/bin/qihse-cluster-daemon"
	@install -m 755 tools/fleet/qihse-fan-agent.py "$(DESTDIR)$(PREFIX)/bin/qihse-fan-agent"

install: install-runtime install-headers
	@echo "Installed public C API and library into $(DESTDIR)$(PREFIX)"

test-public-api-install: libqihse.so backup-cli admin-cli
	python3 tests/test_public_api_install.py

install-host:
	@./scripts/install_qihse.sh $(INSTALL_ARGS)

# Optional page-level encryption for SQLite VFS
ifeq ($(QIHSE_VFS_ENCRYPT),1)
CFLAGS += -DQIHSE_VFS_ENCRYPT=1
endif

# Standalone loadable extension target
qihse_vfs.so: $(SRCS_VFS) persistence/qihse_file_posix.c libqihse.so
	$(CC) $(CFLAGS) -shared -fPIC -o $@ $(SRCS_VFS) persistence/qihse_file_posix.c \
	    $$(pkg-config --cflags --libs sqlite3) -L. -lqihse -lssl -lcrypto -Wl,-rpath,'$$ORIGIN'

# Integration test target
test-sqlite-vfs: qihse_vfs.so tests/test_sqlite_vfs.c
	$(CC) $(CFLAGS) -o $@ tests/test_sqlite_vfs.c ./qihse_vfs.so \
	    -L. -lqihse $$(pkg-config --cflags --libs sqlite3) -Wl,-rpath,'$$ORIGIN'


# CodeGraph: optional native C review engine using QIHSE graph + KV snapshots.
# Requires json-c, OpenSSL and libzstd only for this optional executable.
# This is NOT linked into HAX and adds no mandatory dependency to libqihse.so.
.PHONY: test-codegraph
CODEGRAPH_HELPERS := tools/qihse_codegraph_source.c tools/qihse_codegraph_projection.c tools/qihse_codegraph_generation.c tools/qihse_codegraph_generation_adapter.c tools/qihse_codegraph_checksum.c tools/qihse_codegraph_storage.c tools/qihse_codegraph_packed.c tools/qihse_codegraph_dictionary.c tools/qihse_codegraph_csr.c tools/qihse_codegraph_stream.c
CODEGRAPH_HEADERS := $(CODEGRAPH_HELPERS:.c=.h) tools/qihse_codegraph_progress.h tools/qihse_codegraph_json.h tools/qihse_codegraph_chunked.h tools/qihse_codegraph_zstd.h
qihse-codegraph: tools/qihse_codegraph.c $(CODEGRAPH_HELPERS) $(CODEGRAPH_HEADERS) $(LIB_TARGET) | codegraph-xxh3
	$(CC) -std=c11 -O2 -Wall -Wextra -D_GNU_SOURCE -I./include -I./core \
	  $< $(CODEGRAPH_HELPERS) tools/codegraph_xxh3/build/libqihse_xxh3.a -o $@ -L. -lqihse $(shell pkg-config --cflags --libs json-c openssl libzstd) -pthread -lm -ldl \
	  $(LDFLAGS) -Wl,-rpath,'$$ORIGIN'

test-codegraph: qihse-codegraph test-codegraph-xxh3 test-codegraph-codec test-codegraph-packed test-codegraph-dictionary test-codegraph-csr test-codegraph-progress-native test-codegraph-json test-codegraph-chunked test-codegraph-generations test-codegraph-persisted
	python3 tests/test_codegraph_native.py --binary ./qihse-codegraph
	python3 tests/test_codegraph_storage.py --binary ./qihse-codegraph
	python3 tests/test_codegraph_stream.py --binary ./qihse-codegraph
	python3 tests/test_codegraph_import_staging.py --binary ./qihse-codegraph
	python3 tests/test_codegraph_status_timings.py --binary ./qihse-codegraph
	python3 tests/test_codegraph_auto.py --binary ./qihse-codegraph
	python3 tests/test_codegraph_ids128.py --binary ./qihse-codegraph
	python3 tests/test_codegraph_snapshot_xxh3.py --binary ./qihse-codegraph
	python3 tests/test_codegraph_retention_bound.py --binary ./qihse-codegraph --expect-checksum xxh3-128
	python3 tests/test_codegraph_projection.py --binary ./qihse-codegraph
	python3 tests/test_codegraph_reindex.py
	python3 tests/test_codegraph_progress.py
	python3 tests/test_codegraph_reindex_pipeline.py
	python3 tests/test_codegraph_sources.py --binary ./qihse-codegraph
	python3 tests/test_codegraph_reindex_source.py --binary ./qihse-codegraph
	python3 tests/test_codegraph_json_native.py --binary ./qihse-codegraph
	python3 tests/test_codegraph_query_index.py --binary ./qihse-codegraph
	python3 tests/test_codegraph_accounting.py --binary ./qihse-codegraph
	python3 tests/test_codegraph_accounting_formats.py --binary ./qihse-codegraph
	python3 tests/test_codegraph_runtime_spills.py --binary ./qihse-codegraph
	python3 tests/test_codegraph_remaining_integration.py --binary ./qihse-codegraph
	python3 -m unittest discover -s tests -p 'test_codegraph_incremental.py'

.PHONY: test-codegraph-json test-codegraph-chunked test-codegraph-generations test-codegraph-persisted
test-codegraph-json:
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE -Itools tests/test_codegraph_json.c -o tests/test_codegraph_json $(shell pkg-config --cflags --libs json-c)
	./tests/test_codegraph_json

test-codegraph-chunked: $(LIB_TARGET) | codegraph-xxh3
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE -Iinclude -Icore -Itools \
	  tests/test_codegraph_chunked.c tools/qihse_codegraph_checksum.c tools/qihse_codegraph_storage.c tools/qihse_codegraph_packed.c tools/qihse_codegraph_dictionary.c tools/codegraph_xxh3/build/libqihse_xxh3.a \
	  -o tests/test_codegraph_chunked -L. -lqihse $(shell pkg-config --cflags --libs openssl libzstd) -pthread -lm -ldl $(LDFLAGS) -Wl,-rpath,'$$ORIGIN/..'
	LD_LIBRARY_PATH=.:$$LD_LIBRARY_PATH ./tests/test_codegraph_chunked
	LD_LIBRARY_PATH=.:$$LD_LIBRARY_PATH ./tests/test_codegraph_chunked --large 180000

test-codegraph-generations: $(LIB_TARGET) | codegraph-xxh3
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE -DCG_GENERATION_TEST_FAULTS -Iinclude -Icore -Itools \
	  tests/test_codegraph_generations.c tools/qihse_codegraph_generation.c tools/qihse_codegraph_checksum.c tools/codegraph_xxh3/build/libqihse_xxh3.a \
	  -o tests/test_codegraph_generations -L. -lqihse $(shell pkg-config --cflags --libs openssl libzstd json-c) -pthread -lm -ldl $(LDFLAGS) -Wl,-rpath,'$$ORIGIN/..'
	LD_LIBRARY_PATH=.:$$LD_LIBRARY_PATH ./tests/test_codegraph_generations

test-codegraph-persisted: $(LIB_TARGET) | codegraph-xxh3
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE -Iinclude -Icore -Itools \
	  tests/test_codegraph_persisted.c tools/qihse_codegraph_projection.c tools/qihse_codegraph_csr.c tools/qihse_codegraph_checksum.c tools/codegraph_xxh3/build/libqihse_xxh3.a \
	  -o tests/test_codegraph_persisted -L. -lqihse $(shell pkg-config --cflags --libs openssl libzstd json-c) -pthread -lm -ldl $(LDFLAGS) -Wl,-rpath,'$$ORIGIN/..'
	LD_LIBRARY_PATH=.:$$LD_LIBRARY_PATH ./tests/test_codegraph_persisted

.PHONY: test-codegraph-progress-native
test-codegraph-progress-native:
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE -Itools \
	  tests/test_codegraph_progress_native.c -o tests/test_codegraph_progress_native -pthread
	./tests/test_codegraph_progress_native

.PHONY: test-codegraph-csr
test-codegraph-csr: $(LIB_TARGET)
	$(CC) -std=c11 -O2 -Wall -Wextra -D_GNU_SOURCE -I./include -I./core -I./tools \
	  tests/test_codegraph_csr.c tools/qihse_codegraph_csr.c -o tests/test_codegraph_csr \
	  -L. -lqihse -pthread -lm $(LDFLAGS) -Wl,-rpath,'$$ORIGIN/..'
	LD_LIBRARY_PATH=. ./tests/test_codegraph_csr

# QIHSE Studio: ASP.NET Core 8 + React SPA real-time operations display
.PHONY: studio install-studio
studio:
	@./portal/run-studio.sh

install-studio:
	@./portal/install-studio.sh

# Isolated W12 synthetic FP32 baseline and contract tests.
include benchmarks/w12.mk

# Standalone experimental W12.1 scalar reference, never linked by lib targets.
include quantization/w12.mk

.PHONY: test-w12-engine-baseline
test-w12-engine-baseline:
	python3 -m unittest discover -s benchmarks/scripts -p qihse_w12_engine_baseline_test.py -v

test-serial: test-w12-engine-baseline

.PHONY: test-w12-sidecar
test-w12-sidecar: lib
	mkdir -p build/w12
	$(CC) $(TQ_FLAGS) -Iinclude tests/test_turboquant_sidecar.c \
		quantization/src/qihse_turboquant_sidecar.c $(TQ_SOURCES) \
		-L. -lqihse -lm -o build/w12/test_turboquant_sidecar
	LD_LIBRARY_PATH=. ./build/w12/test_turboquant_sidecar

test-serial: test-w12-sidecar

.PHONY: test-w12-shadow-gate
test-w12-shadow-gate: lib
	python3 benchmarks/scripts/qihse_w12_shadow_gate_test.py
	python3 benchmarks/scripts/qihse_w12_shadow_gate.py --output build/w12/shadow_ci.json

test-serial: test-w12-shadow-gate

.PHONY: test-w11-combined-early
test-w11-combined-early: lib
	bash benchmarks/w11_combined_early.sh 8 7 > build/w11_combined_early_ci.json
	python3 -m json.tool build/w11_combined_early_ci.json > /dev/null

.PHONY: test-w11-combined-recovery
test-w11-combined-recovery: lib
	bash benchmarks/w11_combined_recovery.sh

.PHONY: test-w11-combined-recovery-sanitize
test-w11-combined-recovery-sanitize: lib
	bash benchmarks/w11_combined_recovery.sh --sanitize

test-serial: test-w11-combined-early

# FTS.SAVE/FTS.LOAD adapter: durable per-node projection plus the mandatory
# low-clearance/high-data negative (AGENTS.md invariant #3) and autoload.
test-fts-persist-adapter: lib
	$(CC) $(CFLAGS) -o tests/test_fts_persist_adapter tests/test_fts_persist_adapter.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_fts_persist_adapter

test-serial: test-fts-persist-adapter test-fts-namespace

.PHONY: test-fts-namespace
test-fts-namespace: lib
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_fts_namespace tests/test_fts_namespace.c src/spinnaker/qihse_resp_fts_namespace.c $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_fts_namespace

# Isolated real pinned-QKP shutdown durability and failure-exit regressions.
.PHONY: test-cluster-daemon-shutdown
test-cluster-daemon-shutdown: cluster-daemon
	LD_LIBRARY_PATH=. python3 tests/test_cluster_daemon_shutdown.py

test-serial: test-cluster-daemon-shutdown

# Real sealed-QKP multi-peer replication and low-clearance negative coverage.
.PHONY: test-replication-multi-peer
test-replication-multi-peer: lib keygen
	@mkdir -p build
	$(CC) $(CFLAGS) -UNDEBUG -o tests/test_replication_multi_peer tests/test_replication_multi_peer.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_replication_multi_peer

test-serial: test-replication-multi-peer

test-serial: test-qihse-deps

.PHONY: test-qihse-deps
test-qihse-deps:
	python3 tools/qihse_deps.py validate
	PYTHONPATH=tests python3 -m unittest -v test_qihse_deps

.PHONY: test-codegraph-codec
test-codegraph-codec: $(LIB_TARGET) | codegraph-xxh3
	$(CC) -std=c11 -O2 -Wall -Wextra -D_GNU_SOURCE -I./include -I./core -I./tools \
	  tests/test_codegraph_storage.c tools/qihse_codegraph_checksum.c tools/qihse_codegraph_storage.c tools/qihse_codegraph_packed.c tools/qihse_codegraph_dictionary.c tools/codegraph_xxh3/build/libqihse_xxh3.a -o tests/test_codegraph_storage \
	  -L. -lqihse $(shell pkg-config --cflags --libs libzstd) $(LDFLAGS) -Wl,-rpath,'$$ORIGIN/..'
	LD_LIBRARY_PATH=. ./tests/test_codegraph_storage

test-serial: test-codegraph

.PHONY: test-codegraph-packed
test-codegraph-packed: $(LIB_TARGET)
	$(CC) -std=c11 -O2 -Wall -Wextra -D_GNU_SOURCE -I./include -I./core -I./tools \
	  tests/test_codegraph_packed.c tools/qihse_codegraph_packed.c -o tests/test_codegraph_packed \
	  -L. -lqihse $(shell pkg-config --cflags --libs libzstd openssl) $(LDFLAGS) -Wl,-rpath,'$$ORIGIN/..'
	LD_LIBRARY_PATH=. ./tests/test_codegraph_packed

.PHONY: test-graph-property-index
test-graph-property-index:
	$(CC) -std=c11 -O2 -Wall -Wextra -D_GNU_SOURCE -I./include -I./core -pthread \
	  tests/test_graph_property_index.c src/broad_oak/qihse_graph_store.c \
	  src/black_hole/qihse_arena.c -o tests/test_graph_property_index
	./tests/test_graph_property_index

test-serial: test-graph-property-index

.PHONY: test-codegraph-memory
test-codegraph-memory: $(LIB_TARGET) | codegraph-xxh3
	$(CC) -std=c11 -O2 -Wall -Wextra -D_GNU_SOURCE -I./include -I./core -I./tools \
	  tests/test_codegraph_memory.c tools/qihse_codegraph_checksum.c tools/qihse_codegraph_storage.c tools/qihse_codegraph_packed.c tools/qihse_codegraph_dictionary.c tools/codegraph_xxh3/build/libqihse_xxh3.a -o tests/test_codegraph_memory \
	  -L. -lqihse $(shell pkg-config --cflags --libs libzstd) $(LDFLAGS) -Wl,-rpath,'$$ORIGIN/..'
	LD_LIBRARY_PATH=. ./tests/test_codegraph_memory

test-serial: test-codegraph-memory

.PHONY: test-codegraph-dictionary
test-codegraph-dictionary: $(LIB_TARGET) | codegraph-xxh3
	$(CC) -std=c11 -O2 -Wall -Wextra -D_GNU_SOURCE -Iinclude -Icore -Itools tests/test_codegraph_dictionary.c tools/qihse_codegraph_checksum.c tools/qihse_codegraph_dictionary.c tools/codegraph_xxh3/build/libqihse_xxh3.a -o tests/test_codegraph_dictionary -L. -lqihse $(shell pkg-config --cflags --libs openssl libzstd) -lpthread -lm -ldl
	LD_LIBRARY_PATH=.:$$LD_LIBRARY_PATH ./tests/test_codegraph_dictionary

# Standalone standard XXH3 backends used only for CodeGraph candidate identities.
.PHONY: test-codegraph-xxh3 codegraph-xxh3
codegraph-xxh3:
	$(MAKE) -C tools/codegraph_xxh3 -j60 all

test-codegraph-xxh3:
	$(MAKE) -C tools/codegraph_xxh3 -j60 test

# Opt-in structural-only C/Rust ABI smoke; no production library dependency.
.PHONY: test-ct-recovery-abi
test-ct-recovery-abi:
	@mkdir -p build/ct1-recovery-abi
	cargo build --locked --offline --manifest-path rust/ct1-recovery/Cargo.toml \
	    --target-dir build/ct1-recovery-abi/cargo
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -UNDEBUG -I./include \
	    -o build/ct1-recovery-abi/test_ct1_evidence_abi \
	    tests/test_ct1_evidence_abi.c \
	    build/ct1-recovery-abi/cargo/debug/libqihse_ct1_recovery.a -ldl -lpthread -lm
	./build/ct1-recovery-abi/test_ct1_evidence_abi

# Opt-in structural checks; the context-free archive is disposable-fixture only.
.PHONY: test-ct-recovery-manifest
test-ct-recovery-manifest: $(LIB_TARGET)
	@mkdir -p build/ct1-recovery-manifest
	$(CC) -std=c99 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE \
	    -DQIHSE_CT1_INSECURE_DEV_ARCHIVE -I./include \
	    -o build/ct1-recovery-manifest/test_ct1_recovery_manifest \
	    src/black_hole/qihse_ct1_recovery_manifest.c \
	    tests/test_ct1_recovery_manifest.c -L. -lqihse -lcrypto
	LD_LIBRARY_PATH=.:$$LD_LIBRARY_PATH ./build/ct1-recovery-manifest/test_ct1_recovery_manifest
test-serial: test-ct-recovery-manifest

# Context-free witness is an insecure disposable fixture, never a daemon API.
.PHONY: test-ct1-authority-witness
test-ct1-authority-witness: $(LIB_TARGET)
	@mkdir -p build/ct1-authority-witness
	$(CC) -std=c99 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE -UNDEBUG \
	    -DQIHSE_CT1_INSECURE_DEV_WITNESS -I./include \
	    -o build/ct1-authority-witness/test_ct1_authority_witness \
	    src/black_hole/qihse_ct1_authority_witness.c \
	    src/black_hole/qihse_ct1_recovery_manifest.c \
	    tests/test_ct1_authority_witness.c -L. -lqihse -lcrypto
	LD_LIBRARY_PATH=.:$$LD_LIBRARY_PATH ./build/ct1-authority-witness/test_ct1_authority_witness

# Host-only ledger test; explicit provisioning is not a grant or rollback anchor.
.PHONY: test-ct1-authority-store
test-ct1-authority-store:
	$(MAKE) -C tests/ct1_authority test-host-state
test-serial: test-ct1-authority-store

# Read-only pinned-node quote verification, using disposable ML-DSA keys.
.PHONY: test-ct1-node-quote
test-ct1-node-quote:
	$(MAKE) -C tests/ct1_authority test-quote
test-serial: test-ct1-node-quote

# Local safe prerequisites only. Disabled authority cannot mint/consume grants.
.PHONY: test-ct1-authority test-ct1-authority-service
test-ct1-authority:
	$(MAKE) -C tests/ct1_authority test-ci
test-ct1-authority-service:
	$(MAKE) -C tests/ct1_authority test-service
test-serial: test-ct1-authority-service

.PHONY: test-ct1-disposition
test-ct1-disposition:
	$(MAKE) -C tests/ct1_authority test-disposition
test-serial: test-ct1-disposition

.PHONY: test-wal-checkpoint-journal
test-wal-checkpoint-journal: lib
	$(CC) $(CFLAGS) -o tests/test_wal_checkpoint_journal tests/test_wal_checkpoint_journal.c -L. -lqihse $(LDFLAGS)
	LD_LIBRARY_PATH=. ./tests/test_wal_checkpoint_journal

test-serial: test-wal-checkpoint-journal

# Source custody probe/lease is fixture-only; not linked into production.
.PHONY: test-ct1-source-authority
test-ct1-source-authority:
	@mkdir -p build/ct1-source
	$(CC) -std=c99 -O2 -Wall -Wextra -Werror -UNDEBUG -D_GNU_SOURCE \
	    -I./include -I./core -o build/ct1-source/test_ct1_source_authority \
	    tests/test_ct1_source_authority.c \
	    src/black_hole/qihse_ct1_source_authority.c \
	    src/black_hole/qihse_ct1_recovery_manifest.c -L. -lqihse -lcrypto
	@fixture=$$(sudo -n mktemp -d -p "$$(dirname "$$(pwd)")" \
	    qihse-ct1-source-test.XXXXXX) && \
	    sudo -n env LD_LIBRARY_PATH="$(CURDIR):$${LD_LIBRARY_PATH:-}" \
	    ./build/ct1-source/test_ct1_source_authority "$$fixture"

# Root custody tests remain disposable and separate from production startup.
.PHONY: test-ct1-archive
test-ct1-archive: $(LIB_TARGET)
	@mkdir -p build/ct1-archive
	$(CC) -std=c99 -O2 -Wall -Wextra -Werror -UNDEBUG -D_GNU_SOURCE \
	    -I./include -I./core -o build/ct1-archive/test_ct1_archive \
	    tests/test_ct1_archive.c src/black_hole/qihse_ct1_archive.c \
	    src/black_hole/qihse_ct1_disposition.c src/black_hole/qihse_ct_codec.c \
	    -L. -lqihse -lcrypto
	LD_LIBRARY_PATH=.:$$LD_LIBRARY_PATH ./build/ct1-archive/test_ct1_archive
