hfs_add_cpp_module(
  NAME store_recovery_contract
  TYPE TEST
  SOURCES recovery_contract_test.cc
  MODULE_DEPENDENCIES store_recovery store_segment
)
