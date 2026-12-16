hfs_add_cpp_module(
  NAME git_checks_test
  TYPE TEST
  SOURCES
    git_checks_test.cc
  MODULE_DEPENDENCIES
    git_checks
    git_policy
    git_review
    git_publication
    git_oid
    git_tree
    platform_ports
    cluster
    crypto
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.git_checks_test
    PROPERTIES LABELS "cpp;unit;w6;git;checks" TIMEOUT 90
  )
endif()
