foreach(required HFS_SOURCE_ROOT HFS_ADAPTER_RUNNER)
  if(NOT DEFINED ${required} OR "${${required}}" STREQUAL "")
    message(FATAL_ERROR "${required} is required")
  endif()
endforeach()
if(NOT EXISTS "${HFS_ADAPTER_RUNNER}")
  message(FATAL_ERROR "adapter runner was not built")
endif()

set(adapter_root "${HFS_SOURCE_ROOT}/benchmarks/adapters")
set(environment "${HFS_SOURCE_ROOT}/benchmarks/environment/community-reference.v1.json")
file(SHA256 "${environment}" environment_sha256)
if(NOT environment_sha256 STREQUAL
   "a28eb7e06ce3074a28c9b01e954a6684cda576734a70164aaa2c817c14f947a3")
  message(FATAL_ERROR "pinned hardware/resource inventory drifted")
endif()

set(systems harnessfs-community local-nvme nfsv4.2 beegfs cephfs)
set(config_digests
    0a7004f8da39cc09781d13e667e3bdacb08974738b39b66b643ecf44b6d981b7
    405eebd5e0ff3b4628a556ffe685d1286ccf0bcc002c0784c19ae13bbf16714c
    689dd7a566eeb7da95c0aa3d40405838cf25ac1d5a599cdfea4b76c6e23c07fe
    7165cb24d4af947c45e6f79f24ae2706f7745f9507df66b6ddff834c35f30efd
    391d36c65f779783c854605dd8e67f1f0c96136e034b99a5810b1a6b4d79c827)
set(plan_digests
    fc72258d9d64a754e0553ad10dc6fe3e5d9dc92cf3aab655ea9af4c9623a1797
    c4fc8657d9a028f2c94b2e2fc191a1f41b0641befea3f1d083a0d199ce308ced
    991ce27621913ae9e9fc185102e4048994b7caff57ca14e2b6b7e9f4f7d9c0c0
    03f01bc7465e893f8ab69f2541490fb73b1b845e380bb0fb165791e26782e4b1
    73b576284de0ba5c9cce3c92e46bf7976b544de785b1e86b54a16c4fc3209d7c)

list(LENGTH systems system_count)
math(EXPR last_system "${system_count} - 1")
foreach(index RANGE 0 ${last_system})
  list(GET systems ${index} system)
  list(GET config_digests ${index} expected_config_digest)
  list(GET plan_digests ${index} expected_plan_digest)
  set(config "${adapter_root}/${system}.v1.json")
  file(SHA256 "${config}" observed_config_digest)
  if(NOT observed_config_digest STREQUAL expected_config_digest)
    message(FATAL_ERROR "${system} adapter bytes drifted")
  endif()
  file(READ "${config}" config_json)
  string(JSON schema GET "${config_json}" schema_version)
  string(JSON config_id GET "${config_json}" id)
  string(JSON command_count LENGTH "${config_json}" command_plan)
  string(JSON stable_proof GET "${config_json}" positive_proof stable_write)
  string(JSON protection_proof GET "${config_json}" positive_proof protection)
  string(JSON metadata_proof GET "${config_json}" positive_proof metadata)
  string(JSON cache_proof GET "${config_json}" positive_proof cache_reset)
  if(NOT schema STREQUAL "harnessfs.system-adapter.v1" OR
     NOT config_id STREQUAL system OR command_count LESS 5 OR
     stable_proof STREQUAL "" OR protection_proof STREQUAL "" OR
     metadata_proof STREQUAL "" OR cache_proof STREQUAL "")
    message(FATAL_ERROR "${system} adapter omits a required command or proof")
  endif()
  execute_process(
    COMMAND "${HFS_ADAPTER_RUNNER}" plan "${system}"
    RESULT_VARIABLE plan_status OUTPUT_VARIABLE plan_output
    ERROR_VARIABLE plan_error TIMEOUT 10)
  if(NOT plan_status EQUAL 0 OR
     NOT plan_output MATCHES "configuration_sha256=${expected_config_digest}" OR
     NOT plan_output MATCHES "command_plan_sha256=${expected_plan_digest}" OR
     NOT plan_output MATCHES "required_stable_members=2")
    message(FATAL_ERROR "${system} compiled plan is not bound to its manifest: ${plan_error}${plan_output}")
  endif()
  string(REPLACE "\n" ";" plan_lines "${plan_output}")
  list(FILTER plan_lines EXCLUDE REGEX "^$")
  list(LENGTH plan_lines plan_line_count)
  math(EXPR expected_line_count "${command_count} + 6")
  if(NOT plan_line_count EQUAL expected_line_count)
    message(FATAL_ERROR "${system} compiled plan has hidden or missing commands")
  endif()
  if(command_count GREATER 0)
    math(EXPR last_command "${command_count} - 1")
    foreach(command_index RANGE 0 ${last_command})
      string(JSON argument_count LENGTH "${config_json}" command_plan ${command_index})
      set(expected_arguments "")
      if(argument_count GREATER 0)
        math(EXPR last_argument "${argument_count} - 1")
        foreach(argument_index RANGE 0 ${last_argument})
          string(JSON argument GET "${config_json}" command_plan ${command_index} ${argument_index})
          string(APPEND expected_arguments "\t${argument}")
        endforeach()
      endif()
      math(EXPR output_index "${command_index} + 6")
      list(GET plan_lines ${output_index} compiled_command)
      string(FIND "${compiled_command}" "${expected_arguments}" argument_offset)
      string(LENGTH "${compiled_command}" compiled_length)
      string(LENGTH "${expected_arguments}" arguments_length)
      math(EXPR expected_length "${argument_offset} + ${arguments_length}")
      if(argument_offset LESS 1 OR NOT compiled_length EQUAL expected_length)
        message(FATAL_ERROR "${system} compiled argv ${command_index} differs from its manifest")
      endif()
    endforeach()
  endif()
endforeach()

execute_process(COMMAND "${HFS_ADAPTER_RUNNER}" list
                RESULT_VARIABLE list_status OUTPUT_VARIABLE list_output TIMEOUT 10)
if(NOT list_status EQUAL 0)
  message(FATAL_ERROR "adapter registry cannot be listed")
endif()
foreach(system IN LISTS systems)
  string(REGEX MATCHALL "(^|\n)${system}\t" occurrences "${list_output}")
  list(LENGTH occurrences occurrence_count)
  if(NOT occurrence_count EQUAL 1)
    message(FATAL_ERROR "${system} must occur exactly once in adapter registry")
  endif()
endforeach()
