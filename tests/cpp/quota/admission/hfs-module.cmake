hfs_add_cpp_module(
  NAME quota_admission_contract
  TYPE TEST
  SOURCES admission_contract_test.cc
  MODULE_DEPENDENCIES quota_admission
)

hfs_add_cpp_module(
  NAME ver005_quota_v2_adversarial
  TYPE TEST
  SOURCES ../ver005_quota_v2_adversarial_test.cc
  MODULE_DEPENDENCIES
    namespace_quota_v2
    namespace_quota
    quota_admission
    quota_reserve
    versioning
    snapshot
    manifest
    namespace_core
    format
    crypto
    wal
    platform_ports
    cluster
)
