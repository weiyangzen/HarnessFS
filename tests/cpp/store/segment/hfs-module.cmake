hfs_add_cpp_module(
  NAME store_segment_contract
  TYPE TEST
  SOURCES segment_contract_test.cc
  MODULE_DEPENDENCIES store_segment
)
