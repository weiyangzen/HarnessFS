if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)
  set(_hfs_iouring_locked_deps)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    list(APPEND _hfs_iouring_locked_deps libfuse3)
    get_property(_hfs_locked_names GLOBAL PROPERTY HFS_LOCKED_DEPENDENCY_NAMES)
    if("liburing" IN_LIST _hfs_locked_names)
      find_package(PkgConfig QUIET)
      if(PkgConfig_FOUND)
        pkg_check_modules(_hfs_probe_uring QUIET "liburing>=2.5")
        if(_hfs_probe_uring_FOUND AND _hfs_probe_uring_STATIC_LIBRARIES)
          list(APPEND _hfs_iouring_locked_deps liburing)
        endif()
      endif()
    endif()
  endif()
  hfs_add_cpp_module(
    NAME client_io_uring
    TYPE STATIC_LIBRARY
    SOURCES io_uring.cc
    MODULE_DEPENDENCIES client_core client_mount
    LOCKED_DEPENDENCIES ${_hfs_iouring_locked_deps}
  )
  target_include_directories(
    hfs_client_io_uring
    PUBLIC
      "${HFS_REPOSITORY_ROOT}/include"
      "${HFS_ACTIVE_MODULE_DIRECTORY}"
  )
  target_link_libraries(hfs_client_io_uring PUBLIC Threads::Threads)
endif()
