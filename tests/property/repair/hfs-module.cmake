hfs_add_cpp_module(
  NAME repair_flow_property
  TYPE TEST
  SOURCES repair_flow_property_test.cc
  MODULE_DEPENDENCIES repair_flow
)
if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.repair_flow_property
    PROPERTIES LABELS "cpp;unit;repair-flow-property"
  )
endif()
