hfs_add_cpp_module(
  NAME namespace_topology_contract
  TYPE TEST
  SOURCES namespace_topology_contract_test.cc
  MODULE_DEPENDENCIES namespace_topology namespace_core
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.namespace_topology_contract
    PROPERTIES LABELS "cpp;unit;namespace;topology;raft" TIMEOUT 30
  )
endif()
