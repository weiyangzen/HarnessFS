hfs_add_cpp_module(
  NAME quota_reserve_contract
  TYPE TEST
  SOURCES reserve_contract_test.cc
  MODULE_DEPENDENCIES quota_reserve
)
