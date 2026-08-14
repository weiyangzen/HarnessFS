if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)

  hfs_add_cpp_module(
    NAME daemon_core
    TYPE STATIC_LIBRARY
    SOURCES daemon.cc
    MODULE_DEPENDENCIES rpc_service
  )
  target_include_directories(
    hfs_daemon_core
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_daemon_core PUBLIC Threads::Threads)

  hfs_add_cpp_module(
    NAME hfsd
    TYPE EXECUTABLE
    SOURCES main.cc
    MODULE_DEPENDENCIES daemon_core one_host client_core client_mount
  )
  target_include_directories(
    hfs_hfsd
    PRIVATE "${HFS_REPOSITORY_ROOT}/include"
  )
  set_target_properties(hfs_hfsd PROPERTIES OUTPUT_NAME hfsd)
endif()
