hfs_add_cpp_module(
  NAME rebalance_gc_fault
  TYPE TEST
  SOURCES rebalance_gc_fault_test.cc
  MODULE_DEPENDENCIES gc_proof rebalance locator_journal
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.rebalance_gc_fault
    PROPERTIES LABELS "cpp;fault;gc;rebalance;rebalance-GC-fault"
               TIMEOUT 60
  )
endif()
