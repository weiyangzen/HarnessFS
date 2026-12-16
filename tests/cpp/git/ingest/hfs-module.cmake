hfs_add_cpp_module(
  NAME git_ingest_test
  TYPE TEST
  SOURCES
    git_ingest_test.cc
  MODULE_DEPENDENCIES
    git_ingest
    git_oid
    git_tree
    platform_ports
    cluster
    crypto
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.git_ingest_test
    PROPERTIES LABELS "cpp;unit;w6;git;ingest" TIMEOUT 120
  )
endif()
