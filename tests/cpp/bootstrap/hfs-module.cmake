if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  find_package(Threads REQUIRED)
  hfs_add_cpp_module(
    NAME bootstrap_security_test
    TYPE TEST
    SOURCES bootstrap_security_test.cc
    MODULE_DEPENDENCIES community_bootstrap crypto cluster platform_ports edition_community wal
    LOCKED_DEPENDENCIES openssl
  )
  target_include_directories(hfs_bootstrap_security_test PRIVATE "${HFS_REPOSITORY_ROOT}" "${HFS_REPOSITORY_ROOT}/include")
  target_link_libraries(hfs_bootstrap_security_test PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)

  hfs_add_cpp_module(
    NAME bootstrap_endpoint_test
    TYPE TEST
    SOURCES bootstrap_endpoint_test.cc ../../../src/cli/extensions/HFS-C-0039/join_command.cc
    MODULE_DEPENDENCIES community_bootstrap crypto cluster platform_ports edition_community daemon_queues wal
    LOCKED_DEPENDENCIES openssl
  )
  target_include_directories(hfs_bootstrap_endpoint_test PRIVATE "${HFS_REPOSITORY_ROOT}" "${HFS_REPOSITORY_ROOT}/include" "${HFS_REPOSITORY_ROOT}/src/daemon/queues")
  target_link_libraries(hfs_bootstrap_endpoint_test PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
endif()
