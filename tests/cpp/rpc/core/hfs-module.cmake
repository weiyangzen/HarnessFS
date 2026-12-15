hfs_add_cpp_module(
  NAME rpc_core_contract
  TYPE TEST
  SOURCES rpc_core_contract_test.cc
  MODULE_DEPENDENCIES rpc_frame rpc_service rpc_tls rpc_version
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND TARGET hfs_hfsd)
  hfs_add_cpp_module(
    NAME hfsd_lifecycle_contract
    TYPE TEST
    SOURCES hfsd_lifecycle_contract_test.cc
  )
  add_dependencies(hfs_hfsd_lifecycle_contract hfs_hfsd)
  set_tests_properties(
    cpp.hfsd_lifecycle_contract
    PROPERTIES
      LABELS "cpp;unit;rpc-core;lifecycle"
      TIMEOUT 10
      ENVIRONMENT "HFS_HFSD=$<TARGET_FILE:hfs_hfsd>"
  )
endif()

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.rpc_core_contract
    PROPERTIES LABELS "cpp;unit;rpc-core" TIMEOUT 30
  )
endif()
