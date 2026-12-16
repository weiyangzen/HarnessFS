if(HFS_ENABLE_CPP)
  find_package(ZLIB REQUIRED)
  hfs_add_cpp_module(
    NAME git_ingest
    TYPE STATIC_LIBRARY
    SOURCES
      pack_limits.cc
      pack_quarantine.cc
    MODULE_DEPENDENCIES
      git_oid
      git_tree
      platform_ports
      cluster
      crypto
  )
  target_include_directories(
    hfs_git_ingest
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_git_ingest PUBLIC ZLIB::ZLIB)
endif()
