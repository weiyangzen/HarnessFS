hfs_add_cpp_module(
  NAME store_index_contract
  TYPE TEST
  SOURCES index_contract_test.cc
  MODULE_DEPENDENCIES store_index
)
