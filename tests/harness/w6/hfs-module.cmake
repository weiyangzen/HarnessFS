hfs_add_cpp_module(
  NAME w6_multicell_harness
  TYPE STATIC_LIBRARY
  SOURCES
    multicell_fault_harness.cc
  MODULE_DEPENDENCIES cluster_harness
)

if(HFS_ENABLE_CPP)
  target_include_directories(
    hfs_w6_multicell_harness
    PUBLIC "${HFS_REPOSITORY_ROOT}" "${HFS_REPOSITORY_ROOT}/include"
  )
endif()

hfs_add_cpp_module(
  NAME w6_multicell_orchestrator
  TYPE EXECUTABLE
  SOURCES multicell_fault_orchestrator.cc
  MODULE_DEPENDENCIES w6_multicell_harness
)

hfs_add_cpp_module(
  NAME w6_multicell_harness_test
  TYPE TEST
  SOURCES multicell_fault_harness_test.cc
  MODULE_DEPENDENCIES w6_multicell_harness
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.w6_multicell_harness_test
    PROPERTIES LABELS "cpp;unit;harness;w6;multicell" TIMEOUT 60
  )
endif()
