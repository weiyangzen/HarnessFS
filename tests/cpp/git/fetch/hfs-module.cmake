hfs_add_cpp_module(
  NAME git_fetch_test
  TYPE TEST
  SOURCES
    git_fetch_test.cc
  MODULE_DEPENDENCIES
    git_fetch
    git_pack
    git_oid
    git_tree
    platform_ports
    cluster
    crypto
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.git_fetch_test
    PROPERTIES LABELS "cpp;unit;w6;git;fetch" TIMEOUT 120
  )
endif()
