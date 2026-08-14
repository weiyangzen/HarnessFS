hfs_add_cpp_module(
  NAME metrics_integration_contract
  TYPE TEST
  SOURCES observability_contract_test.cc
  MODULE_DEPENDENCIES metrics control_status repair_throttle client_statfs repair_flow repair_scheduler
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  target_include_directories(
    hfs_metrics_integration_contract
    PRIVATE "${HFS_REPOSITORY_ROOT}/include"
  )
  set_tests_properties(
    cpp.metrics_integration_contract
    PROPERTIES LABELS "cpp;unit;metrics;metrics-integration;repair-backoff" TIMEOUT 60
  )
endif()
