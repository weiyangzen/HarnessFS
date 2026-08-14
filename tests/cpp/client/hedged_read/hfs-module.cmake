hfs_add_cpp_module(
  NAME client_hedged_read_contract
  TYPE TEST
  SOURCES hedged_read_contract_test.cc
  MODULE_DEPENDENCIES client_hedged_read
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.client_hedged_read_contract
    PROPERTIES LABELS "cpp;unit;client-hedged-read;tail-latency" TIMEOUT 30
  )
endif()
