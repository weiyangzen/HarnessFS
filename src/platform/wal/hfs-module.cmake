if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)

  hfs_add_cpp_module(
    NAME wal
    TYPE STATIC_LIBRARY
    SOURCES
      posix_io.cc
      wal_log.cc
      superblock.cc
      checkpoint.cc
    MODULE_DEPENDENCIES crypto
  )
  target_include_directories(hfs_wal PUBLIC "${HFS_REPOSITORY_ROOT}/include")
  target_link_libraries(hfs_wal PUBLIC Threads::Threads)
endif()
