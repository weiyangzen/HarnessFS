hfs_add_cpp_module(
  NAME cluster_harness
  TYPE STATIC_LIBRARY
  SOURCES
    env_guard.cc
    process_supervisor.cc
    fault_plan.cc
    history_recorder.cc
  MODULE_DEPENDENCIES wal format crypto
)

if(HFS_ENABLE_CPP)
  target_include_directories(
    hfs_cluster_harness
    PUBLIC "${HFS_REPOSITORY_ROOT}" "${HFS_REPOSITORY_ROOT}/include"
  )
endif()

hfs_add_cpp_module(
  NAME cluster_harness_runner
  TYPE EXECUTABLE
  SOURCES cluster_harness_runner.cc
  MODULE_DEPENDENCIES cluster_harness
)

hfs_add_cpp_module(
  NAME cluster_harness_test
  TYPE TEST
  SOURCES cluster_harness_test.cc
  MODULE_DEPENDENCIES cluster_harness
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.cluster_harness_test
    PROPERTIES LABELS "cpp;unit;harness" TIMEOUT 60
  )
endif()
