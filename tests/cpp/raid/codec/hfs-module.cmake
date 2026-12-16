hfs_add_cpp_module(
  NAME raid_codec_test
  TYPE TEST
  SOURCES
    product_codec_test.cc
  MODULE_DEPENDENCIES
    raid_codec
    raid_geometry
    platform_ports
    crypto
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.raid_codec_test
    PROPERTIES LABELS "cpp;unit;w6;raid;codec" TIMEOUT 120
  )
endif()
