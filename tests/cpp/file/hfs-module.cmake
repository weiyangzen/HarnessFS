hfs_add_cpp_module(
  NAME unified_file_publication_test
  TYPE TEST
  SOURCES unified_file_publication_test.cc
  MODULE_DEPENDENCIES file_durability manifest format crypto platform_ports namespace_core
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.unified_file_publication_test
    PROPERTIES LABELS "cpp;unit;file;manifest" TIMEOUT 30
  )
endif()
