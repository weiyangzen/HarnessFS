hfs_add_cpp_module(
  NAME ver010_gc_v21_quota_test
  TYPE TEST
  SOURCES
    ver010_gc_v21_quota_test.cc
  MODULE_DEPENDENCIES
    gc_proof_w6
    quota_w6
    gc_proof
    quota_reserve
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
    cpp.ver010_gc_v21_quota_test
    PROPERTIES LABELS "cpp;unit;w6;ver" TIMEOUT 60
  )
endif()
