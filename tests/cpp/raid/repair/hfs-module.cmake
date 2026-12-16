hfs_add_cpp_module(
  NAME raid_repair_test
  TYPE TEST
  SOURCES
    repair_and_solver_test.cc
  MODULE_DEPENDENCIES
    raid_repair
    raid_codec
    raid_geometry
    platform_ports
    crypto
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.raid_repair_test
    PROPERTIES LABELS "cpp;unit;w6;raid;repair" TIMEOUT 120
  )
endif()
