hfs_add_cpp_module(
  NAME coldifier_contract
  TYPE TEST
  SOURCES coldifier_contract_test.cc
  MODULE_DEPENDENCIES coldifier codec distributed_cold distributed_hot format locator_journal manifest placement
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.coldifier_contract
    PROPERTIES LABELS "cpp;unit;coldifier;coldifier-fault;restart" TIMEOUT 120
  )
endif()
