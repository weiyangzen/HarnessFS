if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)
  set(_hfs_mount_locked_deps)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    list(APPEND _hfs_mount_locked_deps libfuse3)
  endif()
  hfs_add_cpp_module(
    NAME client_mount
    TYPE STATIC_LIBRARY
    SOURCES mount.cc
    MODULE_DEPENDENCIES client_core
    LOCKED_DEPENDENCIES ${_hfs_mount_locked_deps}
  )
  target_include_directories(
    hfs_client_mount
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(
    hfs_client_mount
    PUBLIC Threads::Threads
  )
endif()
