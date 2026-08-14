hfs_add_cpp_module(
  NAME gc_proof_contract
  TYPE TEST
  SOURCES proof_contract_test.cc
  MODULE_DEPENDENCIES gc_proof
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.gc_proof_contract
    PROPERTIES LABELS "cpp;unit;gc;proof;reachability;quorum;receipt"
               TIMEOUT 30
  )
endif()
