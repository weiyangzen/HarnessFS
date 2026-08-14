if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)
  hfs_add_cpp_module(
    NAME client_mount
    TYPE STATIC_LIBRARY
    SOURCES mount.cc
    MODULE_DEPENDENCIES client_core
  )
  target_include_directories(
    hfs_client_mount
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(
    hfs_client_mount
    PUBLIC Threads::Threads
    PRIVATE "${CMAKE_DL_LIBS}"
  )
endif()
