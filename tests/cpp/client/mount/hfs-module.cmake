hfs_add_cpp_module(
  NAME client_mount_contract
  TYPE TEST
  SOURCES mount_contract_test.cc
  MODULE_DEPENDENCIES client_mount client_core
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.client_mount_contract
    PROPERTIES LABELS "cpp;unit;client-mount;fuse;security" TIMEOUT 30
  )
endif()
