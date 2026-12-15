if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)

  hfs_add_cpp_module(
    NAME cluster
    TYPE STATIC_LIBRARY
    SOURCES
      encoded_handle.cc
      capacity_snapshot.cc
      posix_auth.cc
      version_shadow_hook.cc
      control_client.cc
    MODULE_DEPENDENCIES crypto
  )
  target_include_directories(hfs_cluster PUBLIC "${HFS_REPOSITORY_ROOT}/include")
  target_link_libraries(hfs_cluster PUBLIC Threads::Threads)
endif()
