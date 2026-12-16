hfs_add_cpp_module(
  NAME raid_layout_test
  TYPE TEST
  SOURCES
    layout_and_receipts_test.cc
  MODULE_DEPENDENCIES
    raid_layout
    raid_codec
    raid_geometry
    platform_ports
    crypto
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.raid_layout_test
    PROPERTIES LABELS "cpp;unit;w6;raid;layout" TIMEOUT 120
  )
endif()
