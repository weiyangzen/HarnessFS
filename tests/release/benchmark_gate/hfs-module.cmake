if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  hfs_add_cpp_module(
    NAME benchmark_p99_isolation_gate
    TYPE TEST
    SOURCES background_p99_isolation_test.cc
    MODULE_DEPENDENCIES
      daemon_queues
      metrics
      coldifier
      codec
      client_hedged_read
      crypto
      wal
      format
      cluster
      platform_ports
    LOCKED_DEPENDENCIES openssl
  )
  target_include_directories(
    hfs_benchmark_p99_isolation_gate
    PRIVATE
      "${HFS_REPOSITORY_ROOT}/include"
      "${HFS_REPOSITORY_ROOT}/src/daemon/queues"
      "${HFS_REPOSITORY_ROOT}/src/client/hedged_read"
  )
  target_link_libraries(hfs_benchmark_p99_isolation_gate PRIVATE OpenSSL::Crypto)
  set_tests_properties(
    cpp.benchmark_p99_isolation_gate
    PROPERTIES LABELS "cpp;unit;performance;release"
               ENVIRONMENT "PYTHONDONTWRITEBYTECODE=1"
               TIMEOUT 120
  )
endif()

if(HFS_BUILD_TESTING)
  find_package(Python3 COMPONENTS Interpreter REQUIRED)
  add_test(
    NAME benchmark.ab_matrix_gate_suite
    COMMAND "${CMAKE_COMMAND}" -E env PYTHONDONTWRITEBYTECODE=1 LC_ALL=C TZ=UTC
            "${Python3_EXECUTABLE}" -m unittest discover -v
            -s "${HFS_ACTIVE_MODULE_DIRECTORY}" -p "test_*.py"
  )
  set_tests_properties(
    benchmark.ab_matrix_gate_suite
    PROPERTIES LABELS "python;unit;performance;release"
               ENVIRONMENT "PYTHONDONTWRITEBYTECODE=1"
               TIMEOUT 180
  )
endif()
