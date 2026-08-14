cmake_minimum_required(VERSION 3.20)

foreach(required HFS_SOURCE_ROOT HFS_TEST_DIRECTORY HFS_CTEST_COMMAND)
  if(NOT DEFINED ${required} OR "${${required}}" STREQUAL "")
    message(FATAL_ERROR "${required} is required")
  endif()
endforeach()

file(REAL_PATH "${HFS_SOURCE_ROOT}" HFS_SOURCE_ROOT)
file(REAL_PATH "${HFS_TEST_DIRECTORY}" HFS_TEST_DIRECTORY)

function(require_file relative)
  if(NOT EXISTS "${HFS_SOURCE_ROOT}/${relative}")
    message(FATAL_ERROR "M4 fixture is missing: ${relative}")
  endif()
endfunction()

function(require_sha256 relative expected)
  require_file("${relative}")
  file(SHA256 "${HFS_SOURCE_ROOT}/${relative}" observed)
  if(NOT observed STREQUAL "${expected}")
    message(FATAL_ERROR "M4 fixture digest drifted: ${relative}")
  endif()
endfunction()

function(read_json relative output)
  require_file("${relative}")
  file(READ "${HFS_SOURCE_ROOT}/${relative}" bytes)
  set(${output} "${bytes}" PARENT_SCOPE)
endfunction()

function(require_json_string json path expected)
  string(REPLACE "." ";" path_parts "${path}")
  string(JSON observed ERROR_VARIABLE json_error GET "${json}" ${path_parts})
  if(json_error OR NOT observed STREQUAL "${expected}")
    message(FATAL_ERROR "JSON field ${path} is not '${expected}'")
  endif()
endfunction()

function(require_json_true json path)
  string(REPLACE "." ";" path_parts "${path}")
  string(JSON observed ERROR_VARIABLE json_error GET "${json}" ${path_parts})
  if(json_error OR NOT observed)
    message(FATAL_ERROR "JSON field ${path} must be true")
  endif()
endfunction()

function(require_json_count json path expected)
  string(REPLACE "." ";" path_parts "${path}")
  string(JSON observed ERROR_VARIABLE json_error LENGTH "${json}" ${path_parts})
  if(json_error OR NOT observed EQUAL ${expected})
    message(FATAL_ERROR "JSON field ${path} must contain ${expected} entries")
  endif()
endfunction()

# The three case manifests are the immutable bridge between the optional
# implementations and the single semantic Community path.  Binding their
# bytes here prevents a test-only retune from silently changing admission.
require_sha256(
  benchmarks/cases/HFS-C-0042/io_uring.v1.json
  4f8464c33a4ff418fa5b3e1049a9ea50532e5d874da26b074b711b63e4c6f6b4
)
require_sha256(
  benchmarks/cases/HFS-C-0043/passthrough.v1.json
  1abe8449eaf726fc5b1240d76f78e36596b7121834fd3a396af844e1c5efec6d
)
require_sha256(
  benchmarks/cases/HFS-C-0044/adaptive-hedge.v1.json
  8a2332226331d9a7b147e66de860e027000ff5265bea99c8006dca32069e88d7
)
require_sha256(
  benchmarks/protocol/community-preregistration.v1.json
  16e1486b0910d560c48fd3fbef78fc7c84eb0209184f5745dcce51ce3df6a4c7
)

read_json(benchmarks/cases/HFS-C-0042/io_uring.v1.json io_uring)
require_json_string("${io_uring}" schema_version harnessfs.fast-path-case.v1)
require_json_string("${io_uring}" case_id HFS-C-0042/io_uring)
require_json_string("${io_uring}" transport fuse-over-io_uring)
require_json_string("${io_uring}" semantic_implementation
                    harnessfs-community-low-level-fuse-v1)
require_json_string("${io_uring}" capability_gate.kernel_minimum 6.14.0)
require_json_string("${io_uring}" capability_gate.libfuse_minimum 3.18.2)
require_json_string("${io_uring}" capability_gate.fallback traditional-/dev/fuse)
require_json_string("${io_uring}" correctness.profile posix)
require_json_string("${io_uring}" correctness.required
                    same-operation-and-fault-matrix-as-traditional-fuse)
require_json_string("${io_uring}" correctness.content_verification
                    required-before-timing-admission)
require_json_true("${io_uring}" measurement.paired)
require_json_true("${io_uring}" measurement.admission.nonempty_eligible_success_path)
require_json_true("${io_uring}" measurement.admission.improvement_required)
require_json_true("${io_uring}" measurement.admission.no_regression_outside_fast_path)
require_json_string("${io_uring}" measurement.admission.confidence_interval
                    paired-95-percent-bootstrap)
require_json_count("${io_uring}" measurement.cache_states 2)
require_json_count("${io_uring}" measurement.conditions 4)

read_json(benchmarks/cases/HFS-C-0043/passthrough.v1.json passthrough)
require_json_string("${passthrough}" schema_version harnessfs.passthrough-fixture.v1)
require_json_string("${passthrough}" item_id HFS-C-0043)
require_json_string("${passthrough}" storage local-nvme)
require_json_true("${passthrough}" generation.complete)
require_json_true("${passthrough}" generation.immutable)
require_json_string("${passthrough}" expected.route fast_path)
require_json_true("${passthrough}" expected.byte_identical)
require_json_string("${passthrough}" expected.recall revoke-before-ack)
require_json_string("${passthrough}" expected.generation_change reject-old)
require_json_string("${passthrough}" expected.process_failure connection-unavailable)

read_json(benchmarks/cases/HFS-C-0044/adaptive-hedge.v1.json hedged)
require_json_string("${hedged}" case_id HFS-C-0044-adaptive-hedge)
require_json_count("${hedged}" layout_cases 2)
require_json_string("${hedged}" layout_cases.0.layout HOT)
require_json_string("${hedged}" layout_cases.0.verification
                    primary_rejected_backup_verified)
require_json_string("${hedged}" layout_cases.1.layout COLD)
require_json_string("${hedged}" layout_cases.1.verification
                    shard_0_rejected_shards_1_2_verified)
string(JSON hot_bytes GET "${hedged}" layout_cases 0 expected_physical_bytes)
string(JSON cold_bytes GET "${hedged}" layout_cases 1 expected_physical_bytes)
if(NOT hot_bytes EQUAL 8 OR NOT cold_bytes EQUAL 9)
  message(FATAL_ERROR "hedged-read amplification fixture changed")
endif()

read_json(benchmarks/protocol/community-preregistration.v1.json protocol)
require_json_true("${protocol}" immutable)
require_json_string("${protocol}" identity.algorithm sha256)
require_json_string("${protocol}" competitive_oracle.bootstrap_algorithm
                    paired-percentile-splitmix64-v1)
require_json_string("${protocol}" competitive_oracle.superiority
                    ci_lower_strictly_greater_than_positive_margin)
require_json_string("${protocol}" competitive_oracle.regression
                    ci_upper_strictly_less_than_negative_margin)
require_json_true("${protocol}" competitive_oracle.release_admission.individual_and_tail_results_remain_gates)
require_json_true("${protocol}" competitive_oracle.release_admission.local_nvme_excluded_from_distributed_competitive_wins)
require_json_string("${protocol}" fairness.local_nvme_role
                    single_host_hardware_ceiling_excluded_from_distributed_wins)
require_json_string("${protocol}" omission_policy.missing_cell
                    incomplete_release_gate)
require_json_string("${protocol}" omission_policy.failed_or_timed_out_run
                    incomplete_release_gate)
require_json_count("${protocol}" workloads 16)
require_json_count("${protocol}" conditions 4)
require_json_count("${protocol}" cache_states 2)

set(real_workloads)
set(micro_workloads)
math(EXPR workload_last 15)
foreach(index RANGE 0 ${workload_last})
  string(JSON workload_class GET "${protocol}" workloads ${index} class)
  string(JSON workload_id GET "${protocol}" workloads ${index} id)
  if(workload_class STREQUAL "real")
    list(APPEND real_workloads "${workload_id}")
  elseif(workload_class STREQUAL "micro")
    list(APPEND micro_workloads "${workload_id}")
  else()
    message(FATAL_ERROR "unknown preregistered workload class: ${workload_id}")
  endif()
endforeach()
list(LENGTH real_workloads real_count)
list(LENGTH micro_workloads micro_count)
if(NOT real_count EQUAL 12 OR NOT micro_count EQUAL 4)
  message(FATAL_ERROR "preregistered real/micro workload partition changed")
endif()

# HFS-C-0045 is the sole authority for optional-path deferral.  The digest
# check makes the boundary explicit without importing any private Enterprise
# implementation or changing the Community phase graph.
require_sha256(
  Artifacts/evidence/HFS-C-0045/acceptance.yaml
  a9a2d62ec3a808ddb80cb9ae37429a5885e14a8a39ce91c1ef8005fd1d437cb3
)
read_json(Artifacts/evidence/HFS-C-0045/acceptance.yaml deferral)
require_json_true("${deferral}" acceptance_satisfied)
require_json_string("${deferral}" acceptance_decision accepted)
require_json_count("${deferral}" changed_paths 0)
string(JSON deferral_text GET "${deferral}" acceptance)
string(JSON deferral_deliverable GET "${deferral}" deliverable)
if(NOT deferral_deliverable STREQUAL
   "public measurement dossier handing RDMA, SPDK, and kernel-front-end candidates to the Enterprise phase; no candidate is admitted to Community")
  message(FATAL_ERROR "HFS-C-0045 deliverable is not the sealed optional-path dossier")
endif()

message(STATUS
  "M4 fast-path fixture gate passed: io_uring, immutable local-NVMe "
  "passthrough, and adaptive hedged reads retain one semantic fallback and "
  "a sealed paired/bootstrap admission protocol")
