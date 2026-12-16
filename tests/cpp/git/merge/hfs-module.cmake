hfs_add_cpp_module(
  NAME git_merge_test
  TYPE TEST
  SOURCES
    git_merge_test.cc
  MODULE_DEPENDENCIES
    git_merge
    git_review
    git_publication
    git_tree
    platform_ports
    cluster
    crypto
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.git_merge_test
    PROPERTIES LABELS "cpp;unit;w6;git;merge" TIMEOUT 90
  )
endif()
