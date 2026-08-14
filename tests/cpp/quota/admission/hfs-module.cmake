hfs_add_cpp_module(
  NAME quota_admission_contract
  TYPE TEST
  SOURCES admission_contract_test.cc
  MODULE_DEPENDENCIES quota_admission
)
