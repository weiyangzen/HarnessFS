hfs_add_cpp_module(
  NAME rpc_core_contract
  TYPE TEST
  SOURCES rpc_core_contract_test.cc
  MODULE_DEPENDENCIES daemon_core rpc_frame rpc_service rpc_version
)

hfs_add_cpp_module(
  NAME hfsd_lifecycle_contract
  TYPE TEST
  SOURCES hfsd_lifecycle_contract_test.cc
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  add_dependencies(hfs_hfsd_lifecycle_contract hfs_hfsd)
  set_tests_properties(
    cpp.rpc_core_contract
    PROPERTIES LABELS "cpp;unit;rpc-core" TIMEOUT 30
  )
  set_tests_properties(
    cpp.hfsd_lifecycle_contract
    PROPERTIES
      LABELS "cpp;unit;rpc-core;lifecycle"
      TIMEOUT 10
      ENVIRONMENT "HFS_HFSD=$<TARGET_FILE:hfs_hfsd>"
  )
endif()
