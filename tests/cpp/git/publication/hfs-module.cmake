hfs_add_cpp_module(
  NAME git_publication_test
  TYPE TEST
  SOURCES
    git_publication_test.cc
  MODULE_DEPENDENCIES
    git_publication
    git_tree
    platform_ports
    cluster
    crypto
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.git_publication_test
    PROPERTIES LABELS "cpp;unit;w6;git;publication" TIMEOUT 90
  )
endif()
