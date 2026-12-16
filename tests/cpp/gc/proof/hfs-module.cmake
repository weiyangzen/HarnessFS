hfs_add_cpp_module(
  NAME gc_proof_contract
  TYPE TEST
  SOURCES proof_contract_test.cc
  MODULE_DEPENDENCIES
    gc_proof
    format
    crypto
    wal
    platform_ports
    cluster
)

hfs_add_cpp_module(
  NAME gc_proof_v2_adversarial
  TYPE TEST
  SOURCES proof_v2_adversarial_test.cc
  MODULE_DEPENDENCIES
    gc_proof_ver_bridge
    gc_proof
    versioning
    snapshot
    manifest
    namespace_core
    format
    crypto
    wal
    platform_ports
    cluster
    edition_community
    extension_retention
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.gc_proof_contract
    PROPERTIES LABELS "cpp;unit;gc;proof;reachability;quorum;receipt"
               TIMEOUT 30
  )
  set_tests_properties(
    cpp.gc_proof_v2_adversarial
    PROPERTIES LABELS "cpp;unit;gc;proof;versioning;adversarial;ver004"
               TIMEOUT 60
  )
endif()
