if(HFS_ENABLE_CPP)
  find_package(ZLIB REQUIRED)
  hfs_add_cpp_module(
    NAME git_pack
    TYPE STATIC_LIBRARY
    SOURCES
      reachability_bitmap.cc
      streaming_pack_generator.cc
    MODULE_DEPENDENCIES
      git_oid
      git_tree
      platform_ports
      cluster
      crypto
  )
  target_include_directories(
    hfs_git_pack
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_git_pack PUBLIC ZLIB::ZLIB)
endif()
