hfs_add_cpp_module(
  NAME placement_contract
  TYPE TEST
  SOURCES planner_contract_test.cc
  MODULE_DEPENDENCIES placement
)

hfs_add_cpp_module(
  NAME placement_resolver_scale_contract
  TYPE TEST
  SOURCES placement_resolver_and_scale_test.cc
  MODULE_DEPENDENCIES placement platform_ports crypto
)
