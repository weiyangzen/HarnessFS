if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  hfs_add_cpp_module(
    NAME git_gateway_test
    TYPE EXECUTABLE
    IS_TEST
    SOURCES
      git_gateway_test.cc
    MODULE_DEPENDENCIES
      git_gateway
      git_fetch
      git_pack
      git_receive
      git_ingest
      git_policy
      git_review
      git_publication
      git_oid
      git_tree
      platform_ports
      cluster
      crypto
  )
  add_test(NAME cpp.git_gateway_test COMMAND hfs_git_gateway_test --verbose)
endif()
