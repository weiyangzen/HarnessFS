cmake_minimum_required(VERSION 3.20)

if(NOT DEFINED HFS_SOURCE_ROOT OR HFS_SOURCE_ROOT STREQUAL "")
  message(FATAL_ERROR "HFS_SOURCE_ROOT is required")
endif()

file(REAL_PATH "${HFS_SOURCE_ROOT}" HFS_SOURCE_ROOT)
set(registry_path "${HFS_SOURCE_ROOT}/tools/build/validation_registry.v1.json")
if(NOT EXISTS "${registry_path}")
  message(FATAL_ERROR "validation registry is missing: ${registry_path}")
endif()

file(READ "${registry_path}" registry)
string(JSON schema_version ERROR_VARIABLE json_error GET "${registry}" schema_version)
if(json_error OR NOT schema_version EQUAL 1)
  message(FATAL_ERROR "validation registry must have schema_version 1")
endif()

string(JSON profile_count ERROR_VARIABLE json_error LENGTH "${registry}" profiles)
if(json_error OR profile_count LESS 1)
  message(FATAL_ERROR "validation registry contains no profiles")
endif()

if(DEFINED HFS_LIST_PROFILES AND HFS_LIST_PROFILES)
  math(EXPR profile_last "${profile_count} - 1")
  foreach(index RANGE 0 ${profile_last})
    string(JSON name GET "${registry}" profiles ${index} name)
    string(JSON description GET "${registry}" profiles ${index} description)
    message("${name}\t${description}")
  endforeach()
  return()
endif()

if(NOT DEFINED HFS_PROFILE OR HFS_PROFILE STREQUAL "")
  message(FATAL_ERROR "HFS_PROFILE is required")
endif()
if(NOT DEFINED HFS_BUILD_ROOT OR HFS_BUILD_ROOT STREQUAL "")
  message(FATAL_ERROR "HFS_BUILD_ROOT is required")
endif()

get_filename_component(HFS_BUILD_ROOT "${HFS_BUILD_ROOT}" ABSOLUTE
                       BASE_DIR "${HFS_SOURCE_ROOT}")
file(MAKE_DIRECTORY "${HFS_BUILD_ROOT}")

set(selected_index -1)
set(seen_names)
math(EXPR profile_last "${profile_count} - 1")
foreach(index RANGE 0 ${profile_last})
  string(JSON candidate GET "${registry}" profiles ${index} name)
  if(candidate IN_LIST seen_names)
    message(FATAL_ERROR "duplicate validation profile: ${candidate}")
  endif()
  list(APPEND seen_names "${candidate}")
  if(candidate STREQUAL HFS_PROFILE)
    set(selected_index ${index})
  endif()
endforeach()

if(selected_index EQUAL -1)
  list(JOIN seen_names ", " available)
  message(FATAL_ERROR "unknown profile '${HFS_PROFILE}'; available: ${available}")
endif()

string(JSON step_count ERROR_VARIABLE json_error LENGTH "${registry}"
       profiles ${selected_index} steps)
if(json_error OR step_count LESS 1)
  message(FATAL_ERROR "profile '${HFS_PROFILE}' contains no steps")
endif()

set(profile_build_root "${HFS_BUILD_ROOT}/${HFS_PROFILE}")
file(MAKE_DIRECTORY "${profile_build_root}")
math(EXPR step_last "${step_count} - 1")
foreach(step_index RANGE 0 ${step_last})
  string(JSON step_name GET "${registry}" profiles ${selected_index} steps
         ${step_index} name)
  string(JSON argument_count ERROR_VARIABLE json_error LENGTH "${registry}"
         profiles ${selected_index} steps ${step_index} argv)
  if(json_error OR argument_count LESS 1)
    message(FATAL_ERROR "profile '${HFS_PROFILE}' step '${step_name}' has no argv")
  endif()

  set(command)
  math(EXPR argument_last "${argument_count} - 1")
  foreach(argument_index RANGE 0 ${argument_last})
    string(JSON argument GET "${registry}" profiles ${selected_index} steps
           ${step_index} argv ${argument_index})
    string(REPLACE "{source}" "${HFS_SOURCE_ROOT}" argument "${argument}")
    string(REPLACE "{build}" "${profile_build_root}" argument "${argument}")
    string(REPLACE "{cmake}" "${CMAKE_COMMAND}" argument "${argument}")
    list(APPEND command "${argument}")
  endforeach()

  message(STATUS "[${HFS_PROFILE}] ${step_name}")
  execute_process(
    COMMAND "${CMAKE_COMMAND}" -E env
            "LC_ALL=C" "TZ=UTC" "SOURCE_DATE_EPOCH=0"
            "CARGO_NET_OFFLINE=true" ${command}
    WORKING_DIRECTORY "${HFS_SOURCE_ROOT}"
    RESULT_VARIABLE result
  )
  if(NOT result EQUAL 0)
    message(FATAL_ERROR
      "profile '${HFS_PROFILE}' failed in step '${step_name}' (exit ${result})")
  endif()
endforeach()

message(STATUS "validation profile '${HFS_PROFILE}' passed")
