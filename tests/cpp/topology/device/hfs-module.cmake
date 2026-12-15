hfs_add_cpp_module(
  NAME topology_device_contract
  TYPE TEST
  SOURCES device_contract_test.cc
  MODULE_DEPENDENCIES topology_device platform_ports
)

hfs_add_cpp_module(
  NAME block_device_security
  TYPE TEST
  SOURCES block_device_security_test.cc
  MODULE_DEPENDENCIES topology_device platform_ports wal
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  target_include_directories(
    hfs_topology_device_contract
    PRIVATE "${HFS_REPOSITORY_ROOT}/include"
  )
  target_include_directories(
    hfs_block_device_security
    PRIVATE "${HFS_REPOSITORY_ROOT}/include"
  )
  set_tests_properties(
    cpp.topology_device_contract
    PROPERTIES LABELS "cpp;unit;topology;ports" TIMEOUT 60
  )
  set_tests_properties(
    cpp.block_device_security
    PROPERTIES LABELS "cpp;unit;security;topology;device" TIMEOUT 60
  )
endif()
