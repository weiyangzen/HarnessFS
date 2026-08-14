hfs_add_cpp_module(
  NAME topology_device_contract
  TYPE TEST
  SOURCES device_contract_test.cc
  MODULE_DEPENDENCIES topology_device placement
)
