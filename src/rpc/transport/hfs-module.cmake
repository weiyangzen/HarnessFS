if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)
  hfs_add_cpp_module(
    NAME rpc_transport
    TYPE STATIC_LIBRARY
    SOURCES
      transport.cc
      rpc_transport_port.cc
    MODULE_DEPENDENCIES
      daemon_queues
      platform_ports
      rpc_frame
      rpc_service
      rpc_tls
      rpc_version
      crypto
      cluster
  )
  target_include_directories(
    hfs_rpc_transport
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_rpc_transport PUBLIC Threads::Threads)
endif()
