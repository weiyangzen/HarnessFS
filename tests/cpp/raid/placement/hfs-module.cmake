hfs_add_cpp_module(
  NAME raid_placement_test
  TYPE TEST
  SOURCES
    placement_and_survival_test.cc
  MODULE_DEPENDENCIES
    raid_placement
    raid_layout
    raid_repair
    raid_codec
    raid_geometry
    platform_ports
    crypto
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.raid_placement_test
    PROPERTIES LABELS "cpp;unit;w6;raid;placement" TIMEOUT 120
  )
endif()
