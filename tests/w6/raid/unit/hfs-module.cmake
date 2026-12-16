hfs_add_cpp_module(
  NAME raid_w6_preharvest_gate_test
  TYPE TEST
  SOURCES
    oracles_math_repair_wire.cc
    oracles_placement_transition_fed_advisor.cc
    preharvest_w6_raid_gate_test.cc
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
    cpp.raid_w6_preharvest_gate_test
    PROPERTIES LABELS "cpp;unit;w6;raid;preharvest" TIMEOUT 300
  )
endif()
