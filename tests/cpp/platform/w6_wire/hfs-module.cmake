hfs_add_cpp_module(
  NAME w6_wire_test
  TYPE TEST
  SOURCES
    w6_wire_and_ports_test.cc
  MODULE_DEPENDENCIES
    platform_ports
    cluster
    crypto
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  target_compile_definitions(
    hfs_w6_wire_test
    PRIVATE HFS_REPO_ROOT_DIR="${HFS_REPOSITORY_ROOT}"
  )
  set_tests_properties(
    cpp.w6_wire_test
    PROPERTIES LABELS "cpp;unit;w6;format;ports" TIMEOUT 60
  )
endif()
