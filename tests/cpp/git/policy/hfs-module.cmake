hfs_add_cpp_module(
  NAME git_policy_test
  TYPE TEST
  SOURCES
    git_policy_test.cc
  MODULE_DEPENDENCIES
    git_policy
    git_oid
    git_review
    git_publication
    git_tree
    platform_ports
    cluster
    crypto
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.git_policy_test
    PROPERTIES LABELS "cpp;unit;w6;git;policy" TIMEOUT 90
  )
endif()
