hfs_add_cpp_module(
  NAME snapshot_contract
  TYPE TEST
  SOURCES snapshot_contract_test.cc
  MODULE_DEPENDENCIES snapshot manifest
)

hfs_add_cpp_module(
  NAME snapshot_fault
  TYPE TEST
  SOURCES snapshot_fault_test.cc
  MODULE_DEPENDENCIES snapshot manifest
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.snapshot_contract
    PROPERTIES LABELS "cpp;unit;snapshot;mvcc;retention" TIMEOUT 30
  )
  set_tests_properties(
    cpp.snapshot_fault
    PROPERTIES LABELS "cpp;unit;snapshot;snapshot-fault;recovery" TIMEOUT 30
  )
endif()
