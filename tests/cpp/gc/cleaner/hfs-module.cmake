hfs_add_cpp_module(
  NAME gc_cleaner_contract
  TYPE TEST
  SOURCES cleaner_contract_test.cc
  MODULE_DEPENDENCIES gc_cleaner store_index store_recovery store_segment store_target crypto wal platform_ports format
)

hfs_add_cpp_module(
  NAME cleaner_fault
  TYPE TEST
  SOURCES cleaner_fault_test.cc
  MODULE_DEPENDENCIES gc_cleaner store_index store_recovery store_segment store_target crypto wal platform_ports format
)
if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.cleaner_fault
    PROPERTIES LABELS "cpp;unit;cleaner-fault" TIMEOUT 30
  )
endif()
