if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  hfs_add_cpp_module(
    NAME security_w6_test
    TYPE TEST
    SOURCES
      wave6_security_adversarial_test.cc
    MODULE_DEPENDENCIES
      capability_w6
      session_w6
      capability_token
      capability_authorization
      session
      security_ca
      platform_ports
      cluster
      wal
      crypto
  )
  target_include_directories(
    hfs_security_w6_test
    PRIVATE "${HFS_REPOSITORY_ROOT}/include"
  )
  set_tests_properties(
    cpp.security_w6_test
    PROPERTIES LABELS "cpp;unit;w6;security" TIMEOUT 60
  )
endif()
