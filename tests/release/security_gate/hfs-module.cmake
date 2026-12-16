if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  hfs_add_cpp_module(
    NAME adversarial_security_gate
    TYPE TEST
    SOURCES adversarial_security_gate_test.cc
    MODULE_DEPENDENCIES
      reproduction_normalizer
      crypto
      wal
      format
      cluster
      platform_ports
      daemon_queues
      edition_community
      rpc_version
      rpc_frame
      rpc_service
      rpc_tls
      rpc_transport
      security_ca
      security_identity
      session
      capability_token
      capability_authorization
      capability_fencing
      client_security
      operation_plan
      topology_device
      community_bootstrap
    LOCKED_DEPENDENCIES openssl
  )
  target_include_directories(
    hfs_adversarial_security_gate
    PRIVATE
      "${HFS_REPOSITORY_ROOT}"
      "${HFS_REPOSITORY_ROOT}/include"
      "${HFS_REPOSITORY_ROOT}/src/daemon/queues"
      "${HFS_REPOSITORY_ROOT}/tools/release/reproduce"
  )
  target_link_libraries(hfs_adversarial_security_gate PRIVATE OpenSSL::SSL OpenSSL::Crypto)
  set_tests_properties(
    cpp.adversarial_security_gate
    PROPERTIES LABELS "cpp;unit;security;release"
               ENVIRONMENT "PYTHONDONTWRITEBYTECODE=1"
               TIMEOUT 120
  )
endif()

if(HFS_BUILD_TESTING)
  find_package(Python3 COMPONENTS Interpreter REQUIRED)
  add_test(
    NAME security.adversarial_matrix_suite
    COMMAND "${CMAKE_COMMAND}" -E env PYTHONDONTWRITEBYTECODE=1 LC_ALL=C TZ=UTC
            "${Python3_EXECUTABLE}" -m unittest discover -v
            -s "${HFS_ACTIVE_MODULE_DIRECTORY}" -p "test_*.py"
  )
  set_tests_properties(
    security.adversarial_matrix_suite
    PROPERTIES LABELS "python;unit;security;release"
               ENVIRONMENT "PYTHONDONTWRITEBYTECODE=1"
               TIMEOUT 180
  )
endif()
