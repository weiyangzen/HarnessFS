hfs_add_cpp_module(
  NAME ver011_workspace_and_shadow_test
  TYPE TEST
  SOURCES
    ver011_workspace_and_shadow_test.cc
  MODULE_DEPENDENCIES
    client_version_shadow_w6
    versioning_w6
    namespace_core_w6
    namespace_core
    platform_ports
    cluster
    crypto
    wal
    format
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.ver011_workspace_and_shadow_test
    PROPERTIES LABELS "cpp;unit;w6;ver" TIMEOUT 60
  )
endif()
