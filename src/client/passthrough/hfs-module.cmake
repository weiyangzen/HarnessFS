if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)
  set(_hfs_passthrough_locked_deps)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    list(APPEND _hfs_passthrough_locked_deps libfuse3)
  endif()
  hfs_add_cpp_module(
    NAME client_passthrough
    TYPE STATIC_LIBRARY
    SOURCES passthrough.cc
    MODULE_DEPENDENCIES client_core crypto platform_ports
    LOCKED_DEPENDENCIES ${_hfs_passthrough_locked_deps}
  )
  target_include_directories(
    hfs_client_passthrough
    PUBLIC
      "${HFS_REPOSITORY_ROOT}/include"
      "${HFS_ACTIVE_MODULE_DIRECTORY}"
  )
  target_link_libraries(hfs_client_passthrough PUBLIC Threads::Threads)
endif()
