hfs_add_cpp_module(
  NAME platform_wal_test
  TYPE TEST
  SOURCES wal_engine_test.cc
  MODULE_DEPENDENCIES wal
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.platform_wal_test
    PROPERTIES LABELS "cpp;unit;wal" TIMEOUT 60
  )
endif()
