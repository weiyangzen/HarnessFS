hfs_add_cpp_module(
  NAME raid_geometry_test
  TYPE TEST
  SOURCES
    geometry_and_edition_test.cc
  MODULE_DEPENDENCIES
    raid_geometry
    platform_ports
    crypto
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  target_compile_definitions(
    hfs_raid_geometry_test
    PRIVATE HFS_REPO_ROOT_DIR="${HFS_REPOSITORY_ROOT}"
  )
  set_tests_properties(
    cpp.raid_geometry_test
    PROPERTIES LABELS "cpp;unit;w6;raid;geometry" TIMEOUT 60
  )
endif()
