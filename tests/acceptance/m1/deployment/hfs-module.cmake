hfs_add_cpp_module(
  NAME one_host_deployment
  TYPE TEST
  SOURCES one_host_deployment_test.cc
  MODULE_DEPENDENCIES control
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  add_dependencies(hfs_one_host_deployment hfs_hfs hfs_hfsd)
  set_tests_properties(
    cpp.one_host_deployment
    PROPERTIES
      LABELS "cpp;integration;one-host-deployment"
      TIMEOUT 120
      SKIP_RETURN_CODE 77
      ENVIRONMENT
        "HFS_CLI=$<TARGET_FILE:hfs_hfs>;HFS_HFSD=$<TARGET_FILE:hfs_hfsd>"
  )
endif()
