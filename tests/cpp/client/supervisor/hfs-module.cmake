hfs_add_cpp_module(
  NAME client_supervisor_contract
  TYPE TEST
  SOURCES supervisor_contract_test.cc
  MODULE_DEPENDENCIES client_supervisor
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.client_supervisor_contract
    PROPERTIES LABELS "cpp;unit;client-supervisor;mount-smoke" TIMEOUT 30
  )
endif()
