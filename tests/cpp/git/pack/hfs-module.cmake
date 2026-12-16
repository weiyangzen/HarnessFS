hfs_add_cpp_module(
  NAME git_pack_test
  TYPE TEST
  SOURCES
    git_pack_test.cc
  MODULE_DEPENDENCIES
    git_pack
    git_oid
    git_tree
    platform_ports
    cluster
    crypto
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.git_pack_test
    PROPERTIES LABELS "cpp;unit;w6;git;pack" TIMEOUT 180
  )
endif()
