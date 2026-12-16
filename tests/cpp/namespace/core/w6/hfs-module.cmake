hfs_add_cpp_module(
  NAME ver009_certified_root_txn_test
  TYPE TEST
  SOURCES
    ver009_certified_root_txn_test.cc
  MODULE_DEPENDENCIES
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
    cpp.ver009_certified_root_txn_test
    PROPERTIES LABELS "cpp;unit;w6;ver" TIMEOUT 60
  )
endif()
