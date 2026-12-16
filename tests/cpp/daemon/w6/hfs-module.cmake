if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME w6_harvest_acceptance
    TYPE TEST
    SOURCES w6_harvest_acceptance_test.cc
    MODULE_DEPENDENCIES
      daemon_w6
      daemon_core
      daemon_server
      crypto
      format
      platform_ports
  )
  if(HFS_BUILD_TESTING)
    target_include_directories(
      hfs_w6_harvest_acceptance
      PRIVATE
        "${HFS_REPOSITORY_ROOT}"
        "${HFS_REPOSITORY_ROOT}/include"
        "${HFS_REPOSITORY_ROOT}/src/daemon/core"
    )
  endif()
endif()
