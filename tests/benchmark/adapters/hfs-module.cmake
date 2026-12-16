if(EXISTS "${HFS_REPOSITORY_ROOT}/benchmarks/adapters/system_adapter.cc")
  find_package(Threads REQUIRED)

  hfs_add_cpp_module(
    NAME benchmark_adapters
    TYPE STATIC_LIBRARY
    ROOT_RELATIVE
    SOURCES
      benchmarks/adapters/system_adapter.cc
      benchmarks/runner/adapters/workload_runner.cc
    MODULE_DEPENDENCIES crypto
  )
  if(HFS_ENABLE_CPP)
    target_link_libraries(hfs_benchmark_adapters PUBLIC Threads::Threads)
  endif()

  hfs_add_cpp_module(
    NAME benchmark_adapter_runner
    TYPE EXECUTABLE
    ROOT_RELATIVE
    SOURCES benchmarks/runner/adapters/main.cc
    MODULE_DEPENDENCIES benchmark_adapters
  )

  hfs_add_cpp_module(
    NAME benchmark_adapters_contract
    TYPE TEST
    SOURCES system_adapters_contract_test.cc
    MODULE_DEPENDENCIES benchmark_adapters
  )

  if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
    add_test(
      NAME benchmark.adapter_manifest_contract
      COMMAND "${CMAKE_COMMAND}"
              "-DHFS_SOURCE_ROOT=${HFS_REPOSITORY_ROOT}"
              "-DHFS_ADAPTER_RUNNER=$<TARGET_FILE:hfs_benchmark_adapter_runner>"
              -P "${HFS_ACTIVE_MODULE_DIRECTORY}/adapter_manifest_contract.cmake"
    )
    set_tests_properties(
      cpp.benchmark_adapters_contract benchmark.adapter_manifest_contract
      PROPERTIES LABELS "cpp;integration;community-production;benchmark-adapters"
    )
  endif()
endif()
