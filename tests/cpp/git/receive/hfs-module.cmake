hfs_add_cpp_module(
  NAME git_receive_test
  TYPE TEST
  SOURCES
    git_receive_test.cc
  MODULE_DEPENDENCIES
    git_receive
    git_ingest
    git_policy
    git_publication
    git_review
    git_oid
    git_tree
    platform_ports
    cluster
    crypto
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.git_receive_test
    PROPERTIES LABELS "cpp;unit;w6;git;receive" TIMEOUT 120
  )
endif()
