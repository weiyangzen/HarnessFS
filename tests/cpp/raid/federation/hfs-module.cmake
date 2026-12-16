hfs_add_cpp_module(
  NAME raid_federation_test
  TYPE TEST
  SOURCES
    federation_and_roster_test.cc
  MODULE_DEPENDENCIES
    raid_federation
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
    cpp.raid_federation_test
    PROPERTIES LABELS "cpp;unit;w6;raid;federation" TIMEOUT 120
  )
endif()
