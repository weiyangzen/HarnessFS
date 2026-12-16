hfs_add_cpp_module(
  NAME r16_live_product_raid_suite_test
  TYPE TEST
  SOURCES
    r16_live_product_raid_suite_test.cc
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
    edition_w6
    edition_community
    cluster
    platform_ports
    crypto
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.r16_live_product_raid_suite_test
    PROPERTIES LABELS "cpp;w6;raid;live;r16" TIMEOUT 300
  )
endif()
