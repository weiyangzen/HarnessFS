hfs_add_cpp_module(
  NAME raid_append_q_test
  TYPE TEST
  SOURCES
    append_drop_q_test.cc
  MODULE_DEPENDENCIES
    raid_append_q
    raid_transition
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
    cpp.raid_append_q_test
    PROPERTIES LABELS "cpp;unit;w6;raid;append_q" TIMEOUT 120
  )
endif()
