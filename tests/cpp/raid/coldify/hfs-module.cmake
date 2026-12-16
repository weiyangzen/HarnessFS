hfs_add_cpp_module(
  NAME raid_coldify_test
  TYPE TEST
  SOURCES
    coldify_and_durability_test.cc
  MODULE_DEPENDENCIES
    raid_coldify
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
    cpp.raid_coldify_test
    PROPERTIES LABELS "cpp;unit;w6;raid;coldify" TIMEOUT 120
  )
endif()
