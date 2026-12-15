hfs_add_cpp_module(
  NAME platform_cluster_test
  TYPE TEST
  SOURCES cluster_core_test.cc
  MODULE_DEPENDENCIES cluster
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.platform_cluster_test
    PROPERTIES LABELS "cpp;unit;cluster" TIMEOUT 60
  )
endif()
