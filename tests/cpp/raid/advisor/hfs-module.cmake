hfs_add_cpp_module(
  NAME raid_advisor_test
  TYPE TEST
  SOURCES
    topology_advisor_test.cc
  MODULE_DEPENDENCIES
    raid_advisor
    raid_append_q
    raid_transition
    raid_federation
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
    cpp.raid_advisor_test
    PROPERTIES LABELS "cpp;unit;w6;raid;advisor" TIMEOUT 180
  )
endif()
