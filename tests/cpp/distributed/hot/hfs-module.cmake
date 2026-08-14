hfs_add_cpp_module(
  NAME distributed_hot_contract
  TYPE TEST
  SOURCES hot_contract_test.cc
  MODULE_DEPENDENCIES distributed_hot
)
