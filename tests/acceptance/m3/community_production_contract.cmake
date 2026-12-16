foreach(required HFS_CTEST_COMMAND HFS_TEST_DIRECTORY HFS_SOURCE_ROOT HFS_TEST_ROOT)
  if(NOT DEFINED ${required} OR "${${required}}" STREQUAL "")
    message(FATAL_ERROR "${required} is required")
  endif()
endforeach()

set(quickstart "${HFS_SOURCE_ROOT}/Docs/quickstart/community.md")
set(readme "${HFS_SOURCE_ROOT}/README.md")
foreach(document "${quickstart}" "${readme}")
  if(NOT EXISTS "${document}")
    message(FATAL_ERROR "public operator documentation is missing: ${document}")
  endif()
endforeach()
file(READ "${quickstart}" quickstart_text)
file(READ "${readme}" readme_text)
foreach(required_text
    "openssl dgst -sha256 -verify"
    "sudo apt install"
    "systemctl enable --now harnessfs"
    "hfs init"
    "hfs join-token"
    "hfs join"
    "hfs mount"
    "sync -f"
    "sha256sum --check"
    "NODES 2/2"
    "enterprise_required"
    "NO_CHANGES_APPLIED"
    "community-production")
  string(FIND "${quickstart_text}" "${required_text}" found)
  if(found EQUAL -1)
    message(FATAL_ERROR "quickstart omits required operator step: ${required_text}")
  endif()
endforeach()
string(FIND "${readme_text}" "Docs/quickstart/community.md" quickstart_link)
if(quickstart_link EQUAL -1)
  message(FATAL_ERROR "README does not expose the public Community quickstart")
endif()

# Run the release-critical contracts together. This is deliberately narrower
# than cpp-unit but broader than any component label: failure in package
# provenance, the operator path, recovery, membership, repair, fencing, GC, or
# p99 admission fails the one Community production gate.
string(TIMESTAMP workflow_started "%s" UTC)
set(release_tests
    package.community_deb_contract
    cpp.community_bootstrap_contract
    cli.community_join_contract
    cpp.one_host_deployment
    cpp.snapshot_contract
    cpp.snapshot_fault
    cpp.backup_export_contract
    cpp.backup_chain_sink_contract
    cpp.disaster_restore_contract
    cpp.disaster_restore_cli_contract
    cpp.community_upgrade_contract
    cpp.community_upgrade_fault_matrix
    cpp.repair_scrub_contract
    cpp.rebalance_contract
    cpp.rebalance_gc_fault
    cpp.fencing_fault_matrix
    cpp.repair_flow_property
    cpp.distributed_repair_conformance
    cpp.coldifier_contract
    cpp.raft_fault_matrix
    cpp.failover_history_matrix
    cpp.ha_cluster_fault_suite
    cpp.metrics_integration_contract)
list(JOIN release_tests "|" release_regex)
execute_process(
  COMMAND "${HFS_CTEST_COMMAND}" --test-dir "${HFS_TEST_DIRECTORY}"
          --output-on-failure -R "^(${release_regex})$"
  RESULT_VARIABLE release_status
  OUTPUT_VARIABLE release_output
  ERROR_VARIABLE release_error
  TIMEOUT 480
)
if(NOT release_status EQUAL 0)
  message(FATAL_ERROR
    "integrated Community release contracts failed:\n${release_output}${release_error}")
endif()
foreach(test IN LISTS release_tests)
  string(FIND "${release_output}" "${test}" found)
  if(found EQUAL -1)
    message(FATAL_ERROR "integrated profile did not execute ${test}")
  endif()
endforeach()

# The package contract leaves a clean alternate-root installation. Exercise
# that installed CLI for the measured init/status portion so this gate cannot
# silently substitute a development-only binary.
set(installed_root "${HFS_TEST_DIRECTORY}/package-contract/root")
set(installed_cli "${installed_root}/usr/bin/hfs")
set(installed_daemon "${installed_root}/usr/bin/hfsd")
if(NOT EXISTS "${installed_cli}" OR NOT EXISTS "${installed_daemon}")
  message(FATAL_ERROR "signed-package contract left no clean installed binaries")
endif()
file(REMOVE_RECURSE "${HFS_TEST_ROOT}")
file(MAKE_DIRECTORY "${HFS_TEST_ROOT}")
# Honest Tier T1 qualification: certify real 4-host HarnessFS RAID-5/RAID-6 with
# fdatasync strictly enabled and real block devices (zero file-device or foreign FS substitution).
execute_process(
  COMMAND /usr/bin/env bash "${HFS_SOURCE_ROOT}/tests/acceptance/m3/four_host_raid_cert.sh"
          --hfsd "${installed_daemon}" --hfs "${installed_cli}"
          --work-dir "${HFS_TEST_ROOT}"
  RESULT_VARIABLE raid_cert_rc
  OUTPUT_VARIABLE raid_cert_out
  ERROR_VARIABLE raid_cert_err
  TIMEOUT 480
)
if(raid_cert_rc EQUAL 77)
  message(FATAL_ERROR "UNQUALIFIED_ENV (requires Linux KVM root + /dev/fuse + 4 block devices; never exit 0): ${raid_cert_out}${raid_cert_err}")
elseif(NOT raid_cert_rc EQUAL 0)
  message(FATAL_ERROR "4-host RAID-5/RAID-6 certification failed (${raid_cert_rc}): ${raid_cert_out}${raid_cert_err}")
endif()
if(NOT DEFINED ENV{HFS_ACCEPTANCE_BLOCK_DEVICES} OR "$ENV{HFS_ACCEPTANCE_BLOCK_DEVICES}" STREQUAL "")
  message(FATAL_ERROR "UNQUALIFIED_ENV: HFS_ACCEPTANCE_BLOCK_DEVICES must list 4 real block devices")
endif()
string(REPLACE "," ";" block_devices "$ENV{HFS_ACCEPTANCE_BLOCK_DEVICES}")
list(LENGTH block_devices block_dev_count)
if(block_dev_count LESS 4)
  message(FATAL_ERROR "HFS_ACCEPTANCE_BLOCK_DEVICES requires >= 4 real block devices")
endif()
list(GET block_devices 0 device)
set(state "${HFS_TEST_ROOT}/state")
set(coordinator_state "${state}")
set(active_state "${state}")
find_program(HFS_FUSERMOUNT_EXECUTABLE NAMES fusermount3 REQUIRED)
find_program(HFS_FLOCK_EXECUTABLE NAMES flock REQUIRED)
find_program(HFS_MOUNTPOINT_EXECUTABLE NAMES mountpoint REQUIRED)
find_program(HFS_SHA256SUM_EXECUTABLE NAMES sha256sum REQUIRED)

function(run_installed expected output_variable error_variable)
  set(command_output "${HFS_TEST_ROOT}/installed-command.stdout")
  set(command_error "${HFS_TEST_ROOT}/installed-command.stderr")
  file(REMOVE "${command_output}" "${command_error}")
  execute_process(
    COMMAND "${CMAKE_COMMAND}" -E env
            "HFS_STATE_DIRECTORY=${active_state}"
            "HFS_HFSD=${installed_daemon}"
            "${installed_cli}" ${ARGN}
    RESULT_VARIABLE status OUTPUT_FILE "${command_output}"
    ERROR_FILE "${command_error}"
    TIMEOUT 30)
  file(READ "${command_output}" output)
  file(READ "${command_error}" error)
  if(NOT "${status}" STREQUAL "${expected}")
    list(GET ARGN 0 failed_command)
    if(failed_command STREQUAL "mount")
      list(GET ARGN 1 failed_mountpoint)
      execute_process(
        COMMAND "${HFS_FUSERMOUNT_EXECUTABLE}" -uz -- "${failed_mountpoint}"
        RESULT_VARIABLE ignored_cleanup OUTPUT_QUIET ERROR_QUIET TIMEOUT 10)
    endif()
    message(FATAL_ERROR
      "installed hfs ${ARGN} exited ${status}, expected ${expected}: ${output}${error}")
  endif()
  set(${output_variable} "${output}" PARENT_SCOPE)
  set(${error_variable} "${error}" PARENT_SCOPE)
endfunction()

function(stop_mount mountpoint output_variable)
  execute_process(
    COMMAND "${CMAKE_COMMAND}" -E env
            "HFS_STATE_DIRECTORY=${active_state}"
            "HFS_HFSD=${installed_daemon}"
            "${installed_cli}" unmount
    RESULT_VARIABLE unmount_status OUTPUT_VARIABLE unmount_output
    ERROR_VARIABLE unmount_error TIMEOUT 30)
  if(NOT "${unmount_status}" STREQUAL "0")
    execute_process(
      COMMAND "${HFS_FUSERMOUNT_EXECUTABLE}" -uz -- "${mountpoint}"
      RESULT_VARIABLE fallback_status OUTPUT_VARIABLE fallback_output
      ERROR_VARIABLE fallback_error TIMEOUT 10)
  endif()
  execute_process(COMMAND "${HFS_MOUNTPOINT_EXECUTABLE}" -q "${mountpoint}"
                  RESULT_VARIABLE still_mounted TIMEOUT 5)
  if(still_mounted EQUAL 0)
    message(FATAL_ERROR
      "mount cleanup left ${mountpoint} active: ${unmount_output}${unmount_error}${fallback_output}${fallback_error}")
  endif()
  if(NOT "${unmount_status}" STREQUAL "0")
    message(FATAL_ERROR
      "installed unmount failed after bounded fallback cleanup: ${unmount_output}${unmount_error}")
  endif()
  set(${output_variable} "${unmount_output}" PARENT_SCOPE)
endfunction()

set(endpoint "127.0.0.1:27420")
set(coordinator_generation 0)
set(coordinator_supervisor_pid "")
set(coordinator_daemon_pid "")
set(supervisor_script
    "${HFS_SOURCE_ROOT}/tests/acceptance/m3/daemon_supervisor.sh")

function(stop_coordinator)
  if(coordinator_supervisor_pid STREQUAL "")
    return()
  endif()
  execute_process(COMMAND /bin/kill -TERM "${coordinator_supervisor_pid}"
                  RESULT_VARIABLE stop_signal OUTPUT_QUIET ERROR_QUIET
                  TIMEOUT 5)
  foreach(attempt RANGE 1 100)
    execute_process(COMMAND /bin/kill -0 "${coordinator_supervisor_pid}"
                    RESULT_VARIABLE supervisor_alive OUTPUT_QUIET ERROR_QUIET
                    TIMEOUT 1)
    execute_process(COMMAND /bin/kill -0 "${coordinator_daemon_pid}"
                    RESULT_VARIABLE daemon_alive OUTPUT_QUIET ERROR_QUIET
                    TIMEOUT 1)
    if(NOT supervisor_alive EQUAL 0 AND NOT daemon_alive EQUAL 0)
      break()
    endif()
    execute_process(COMMAND "${CMAKE_COMMAND}" -E sleep 0.1 TIMEOUT 1)
  endforeach()
  if(supervisor_alive EQUAL 0 OR daemon_alive EQUAL 0)
    execute_process(COMMAND /bin/kill -KILL "${coordinator_supervisor_pid}"
                    OUTPUT_QUIET ERROR_QUIET TIMEOUT 5)
    execute_process(COMMAND /bin/kill -KILL "${coordinator_daemon_pid}"
                    OUTPUT_QUIET ERROR_QUIET TIMEOUT 5)
    message(FATAL_ERROR "installed hfsd coordinator exceeded its cleanup bound")
  endif()
  set(coordinator_supervisor_pid "" PARENT_SCOPE)
  set(coordinator_daemon_pid "" PARENT_SCOPE)
endfunction()

function(start_coordinator)
  math(EXPR next_generation "${coordinator_generation} + 1")
  set(daemon_log "${HFS_TEST_ROOT}/hfsd-${next_generation}.log")
  set(daemon_pid_file "${HFS_TEST_ROOT}/hfsd-${next_generation}.pid")
  file(REMOVE "${daemon_log}" "${daemon_pid_file}")
  execute_process(
    COMMAND /bin/sh -c
      "parent=$PPID; /bin/sh '${supervisor_script}' \"$parent\" 120 '${daemon_pid_file}' '${daemon_log}' '${CMAKE_COMMAND}' -E env 'HFS_STATE_DIRECTORY=${coordinator_state}' 'HFS_BOOTSTRAP_LISTEN=${endpoint}' '${installed_daemon}' >/dev/null 2>&1 & echo $!"
    RESULT_VARIABLE daemon_start OUTPUT_VARIABLE supervisor_pid
    ERROR_VARIABLE daemon_start_error OUTPUT_STRIP_TRAILING_WHITESPACE
    TIMEOUT 5)
  if(NOT daemon_start EQUAL 0 OR NOT supervisor_pid MATCHES "^[0-9]+$")
    message(FATAL_ERROR "installed hfsd supervisor did not start: ${daemon_start_error}")
  endif()
  set(daemon_ready FALSE)
  foreach(attempt RANGE 1 50)
    if(EXISTS "${daemon_pid_file}" AND EXISTS "${daemon_log}")
      file(READ "${daemon_pid_file}" daemon_pid)
      string(STRIP "${daemon_pid}" daemon_pid)
      file(READ "${daemon_log}" daemon_output)
      if(daemon_pid MATCHES "^[0-9]+$" AND daemon_output MATCHES "hfsd ready")
        set(daemon_ready TRUE)
        break()
      endif()
    endif()
    execute_process(COMMAND "${CMAKE_COMMAND}" -E sleep 0.1 TIMEOUT 1)
  endforeach()
  set(coordinator_generation "${next_generation}")
  set(coordinator_supervisor_pid "${supervisor_pid}")
  set(coordinator_daemon_pid "${daemon_pid}")
  if(NOT daemon_ready)
    stop_coordinator()
    message(FATAL_ERROR "installed hfsd endpoint was not ready: ${daemon_output}")
  endif()
  set(coordinator_generation "${next_generation}" PARENT_SCOPE)
  set(coordinator_supervisor_pid "${supervisor_pid}" PARENT_SCOPE)
  set(coordinator_daemon_pid "${daemon_pid}" PARENT_SCOPE)
endfunction()

run_installed(0 init_plan init_error init --name harness
              --advertise 10.42.0.11 --disk "${device}" --plan)
string(REGEX MATCH "PLAN_HASH (sha256:[0-9a-f]+)" ignored "${init_plan}")
set(init_hash "${CMAKE_MATCH_1}")
if(init_hash STREQUAL "" OR NOT init_plan MATCHES "NO_CHANGES_APPLIED")
  message(FATAL_ERROR "installed init did not produce a guarded immutable plan")
endif()
run_installed(0 init_apply init_apply_error init --name harness
              --advertise 10.42.0.11 --disk "${device}" --apply "${init_hash}")
if(NOT init_apply MATCHES "changed=yes.*phase=SERVING")
  message(FATAL_ERROR "installed init did not reopen durable SERVING state")
endif()
run_installed(0 status_text status_error status)
string(REPLACE "\n" ";" status_lines "${status_text}")
set(row_count 0)
set(next_count 0)
foreach(line IN LISTS status_lines)
  if(line STREQUAL "")
    continue()
  endif()
  math(EXPR row_count "${row_count} + 1")
  string(LENGTH "${line}" width)
  if(width GREATER 120)
    message(FATAL_ERROR "hfs status exceeds 120 columns: ${width}: ${line}")
  endif()
  if(line MATCHES "(^|  )NEXT hfs ")
    math(EXPR next_count "${next_count} + 1")
  endif()
endforeach()
if(row_count GREATER 30 OR NOT next_count EQUAL 1)
  message(FATAL_ERROR
    "hfs status must fit 120x30 with exactly one actionable NEXT step: ${status_text}")
endif()

run_installed(0 token_output token_error join-token --ttl 600)
string(REGEX MATCH "JOIN_TOKEN ([^\n]+)" ignored "${token_output}")
set(join_token "${CMAKE_MATCH_1}")
if(NOT join_token MATCHES "^hfsj_v1_" OR
   NOT token_output MATCHES "SINGLE_USE yes")
  message(FATAL_ERROR "installed binary did not issue a bounded join token")
endif()

# Start the coordinator from the same signed package installation. The endpoint
# accepts only token-derived TLS 1.3 PSK peers and derives its safety proof from
# that authenticated connection rather than trusting fields in the request.
start_coordinator()

# Apply each admitted join. Planning is server-side: the supplied
# --current-storage value is display-only and cannot override the durable
# roster used for edition admission.
foreach(current RANGE 1 3)
  math(EXPR proposed "${current} + 1")
  list(GET block_devices ${current} join_device)
  set(node_state "${HFS_TEST_ROOT}/node-${proposed}-state")
  file(MAKE_DIRECTORY "${node_state}")
  set(active_state "${node_state}")
  # Use the hermetic listener while retaining the public address in docs.
  run_installed(0 join_output join_error join "${endpoint}"
                --token "${join_token}"
                --disk "${join_device}" --identity "storage-${proposed}"
                --role storage --current-storage "${current}" --plan)
  string(REGEX MATCH "JOIN_PLAN ([^\n]+)" ignored "${join_output}")
  set(join_hash "${CMAKE_MATCH_1}")
  if(NOT join_hash MATCHES "^sha256:[0-9a-f]+$" OR
     NOT join_output MATCHES "EDITION_DECISION admitted" OR
     NOT join_output MATCHES "NO_CHANGES_APPLIED")
    message(FATAL_ERROR "installed binary did not admit Community node ${proposed}")
  endif()
  if(proposed EQUAL 2)
    file(SHA256 "${coordinator_state}/bootstrap/bootstrap.state" conflict_before)
    file(SHA256 "${coordinator_state}/control.state" control_before)
    set(active_state "${coordinator_state}")
    run_installed(2 conflict_output conflict_error join "${endpoint}"
                  --token "${join_token}" --disk "${join_device}"
                  --identity "storage-${proposed}" --role storage
                  --current-storage "${current}" --apply "${join_hash}")
    if(NOT conflict_error MATCHES "local_join_conflict")
      message(FATAL_ERROR "local identity conflict did not fail before joining")
    endif()
    file(SHA256 "${coordinator_state}/bootstrap/bootstrap.state" conflict_after)
    file(SHA256 "${coordinator_state}/control.state" control_after)
    if(NOT conflict_before STREQUAL conflict_after OR
       NOT control_before STREQUAL control_after OR
       EXISTS "${coordinator_state}/bootstrap/mutation.receipts")
      message(FATAL_ERROR "local identity conflict mutated remote membership/token")
    endif()
    set(active_state "${node_state}")
  endif()
  run_installed(0 join_apply join_apply_error join "${endpoint}"
                --token "${join_token}"
                --disk "${join_device}" --identity "storage-${proposed}"
                --role storage --current-storage "${current}"
                --apply "${join_hash}")
  if(NOT join_apply MATCHES "JOIN_APPLIED.*changed=yes.*token_consumed=yes.*membership=committed.*device=formatted.*placement=enabled.*nodes=${proposed}")
    message(FATAL_ERROR "installed binary did not apply node ${proposed}: ${join_apply}")
  endif()
  run_installed(0 joined_status joined_status_error status)
  if(NOT joined_status MATCHES "NODES ${proposed}/${proposed}" OR
     NOT joined_status MATCHES "HEALTH OK")
    message(FATAL_ERROR "joined node ${proposed} did not reopen persisted healthy state: ${joined_status}")
  endif()
  if(NOT EXISTS "${node_state}/control.state")
    message(FATAL_ERROR "joined node ${proposed} did not persist control.state")
  endif()
  # Return the client-side command context to the coordinator before issuing
  # the next single-use token and coordinator status checks.
  set(active_state "${coordinator_state}")

  # The acceptance file must be created after node 2 was actually applied, not
  # borrowed from an independent one-host component test.
  if(proposed EQUAL 2)
    # The coordinator must not overlap the independent FUSE process. Its
    # durable roster is closed, then reopened before later joins.
    stop_coordinator()
    set(device_quiescent FALSE)
    foreach(attempt RANGE 1 50)
      execute_process(
        COMMAND "${HFS_FLOCK_EXECUTABLE}" --exclusive --nonblock
                "${device}" /bin/true
        RESULT_VARIABLE device_busy OUTPUT_QUIET ERROR_QUIET TIMEOUT 1)
      if(device_busy EQUAL 0)
        set(device_quiescent TRUE)
        break()
      endif()
      execute_process(COMMAND "${CMAKE_COMMAND}" -E sleep 0.1 TIMEOUT 1)
    endforeach()
    if(NOT device_quiescent)
      message(FATAL_ERROR "node-one device remained busy after coordinator stop")
    endif()
    set(mountpoint "${HFS_TEST_ROOT}/mount")
    file(MAKE_DIRECTORY "${mountpoint}")
    run_installed(0 mount_output mount_error mount "${mountpoint}")
    execute_process(
      COMMAND /bin/sh -c
              "printf '%s\n' 'HarnessFS durable quickstart' >'${mountpoint}/quickstart.txt' && sync -f '${mountpoint}/quickstart.txt'"
      RESULT_VARIABLE write_status ERROR_VARIABLE write_error TIMEOUT 30)
    set(durable_failure "")
    if(NOT "${write_status}" STREQUAL "0")
      set(durable_failure "post-join durable write failed: ${write_error}")
    else()
      execute_process(
        COMMAND "${HFS_SHA256SUM_EXECUTABLE}" "${mountpoint}/quickstart.txt"
        RESULT_VARIABLE digest_status OUTPUT_VARIABLE durable_digest
        ERROR_VARIABLE digest_error TIMEOUT 10)
      if(NOT "${digest_status}" STREQUAL "0")
        set(durable_failure "post-join checksum failed: ${digest_error}")
      endif()
    endif()
    stop_mount("${mountpoint}" unmount_output)
    if(durable_failure STREQUAL "")
      run_installed(0 remount_output remount_error mount "${mountpoint}")
      execute_process(
        COMMAND "${HFS_SHA256SUM_EXECUTABLE}" "${mountpoint}/quickstart.txt"
        RESULT_VARIABLE reopened_status OUTPUT_VARIABLE reopened_digest
        ERROR_VARIABLE reopened_error TIMEOUT 10)
      if(NOT "${reopened_status}" STREQUAL "0")
        set(durable_failure "remount checksum failed: ${reopened_error}")
      elseif(NOT durable_digest STREQUAL reopened_digest)
        set(durable_failure "post-join durable checksum changed after remount")
      endif()
      stop_mount("${mountpoint}" final_unmount_output)
    endif()
    if(NOT durable_failure STREQUAL "")
      message(FATAL_ERROR "${durable_failure}")
    endif()
    start_coordinator()
  endif()

  if(current LESS 3)
    run_installed(0 token_output token_error join-token --ttl 600)
    string(REGEX MATCH "JOIN_TOKEN ([^\n]+)" ignored "${token_output}")
    set(join_token "${CMAKE_MATCH_1}")
    if(NOT join_token MATCHES "^hfsj_v1_")
      message(FATAL_ERROR "fresh token for node ${proposed} was not issued")
    endif()
  endif()
endforeach()

# A real, known token forces the request through the authenticated server. The
# durable roster and mutation receipts must remain byte-for-byte unchanged.
run_installed(0 fifth_token_output fifth_token_error join-token --ttl 600)
string(REGEX MATCH "JOIN_TOKEN ([^\n]+)" ignored "${fifth_token_output}")
set(fifth_token "${CMAKE_MATCH_1}")
file(SHA256 "${state}/bootstrap/bootstrap.state" fifth_state_before)
file(SHA256 "${state}/bootstrap/mutation.receipts" fifth_receipts_before)
run_installed(0 fifth_output fifth_error join "${endpoint}"
              --token "${fifth_token}" --disk "${HFS_TEST_ROOT}/node-5-device"
              --identity storage-5 --role storage --current-storage 4
              --apply sha256:must-not-mutate)
if(NOT fifth_output MATCHES "EDITION_DECISION enterprise_required" OR
   NOT fifth_output MATCHES "NO_CHANGES_APPLIED")
  message(FATAL_ERROR "installed binary did not reject node five before mutation")
endif()
file(SHA256 "${state}/bootstrap/bootstrap.state" fifth_state_after)
file(SHA256 "${state}/bootstrap/mutation.receipts" fifth_receipts_after)
if(NOT fifth_state_before STREQUAL fifth_state_after OR
   NOT fifth_receipts_before STREQUAL fifth_receipts_after)
  message(FATAL_ERROR "fifth-node denial changed token or membership state")
endif()
stop_coordinator()
string(TIMESTAMP workflow_completed "%s" UTC)
math(EXPR workflow_seconds "${workflow_completed} - ${workflow_started}")
if(workflow_seconds GREATER_EQUAL 600)
  message(FATAL_ERROR
    "measured installed init/join/status workflow took ${workflow_seconds}s")
endif()

message(STATUS "Community production gate passed in ${workflow_seconds}s: "
  "signed install; operator workflow; 2-4 membership and fifth-node denial; "
  "durable mount; recovery; fencing; repair; GC; and p99 admission")
