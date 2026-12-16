hfs_add_cpp_module(
  NAME versioning_contract
  TYPE TEST
  SOURCES versioning_contract_test.cc
  MODULE_DEPENDENCIES
    versioning
    snapshot
    namespace_core
    namespace_attributes
    manifest
    format
    crypto
    platform_ports
    cluster
    edition_community
    extension_retention
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.versioning_contract
    PROPERTIES LABELS "cpp;unit;versioning;snapshot;cow;retention" TIMEOUT 30
  )
endif()
