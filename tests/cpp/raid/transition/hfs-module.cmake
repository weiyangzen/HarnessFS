hfs_add_cpp_module(
  NAME raid_transition_test
  TYPE TEST
  SOURCES
    transition_crash_matrix_test.cc
  MODULE_DEPENDENCIES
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
    cpp.raid_transition_test
    PROPERTIES LABELS "cpp;unit;w6;raid;transition" TIMEOUT 180
  )
endif()
