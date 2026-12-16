if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  hfs_add_cpp_module(
    NAME daemon_mount_contract
    TYPE TEST
    SOURCES daemon_mount_contract_test.cc
    MODULE_DEPENDENCIES
      daemon_core
      daemon_server
      daemon_mount_assembly
  )
  target_include_directories(
    hfs_daemon_mount_contract
    PRIVATE
      "${HFS_REPOSITORY_ROOT}/include"
      "${HFS_REPOSITORY_ROOT}"
  )
endif()
