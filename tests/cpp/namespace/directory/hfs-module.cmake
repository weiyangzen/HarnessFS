hfs_add_cpp_module(
  NAME namespace_directory_contract
  TYPE TEST
  SOURCES directory_contract_test.cc
  MODULE_DEPENDENCIES
    namespace_directory
    namespace_handles
    namespace_core
    cluster
    crypto
    platform_ports
    format
)

hfs_add_cpp_module(
  NAME namespace_ver008_v2_contract
  TYPE TEST
  SOURCES ver008_v2_contract_test.cc
  MODULE_DEPENDENCIES
    namespace_directory
    namespace_handles
    namespace_attributes
    namespace_core
    cluster
    crypto
    platform_ports
    format
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.namespace_directory_contract
    cpp.namespace_ver008_v2_contract
    PROPERTIES LABELS "cpp;unit;namespace;readdir;durability" TIMEOUT 30
  )
endif()
