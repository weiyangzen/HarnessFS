if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME git_fetch
    TYPE STATIC_LIBRARY
    SOURCES
      pkt_line.cc
      upload_pack_session.cc
    MODULE_DEPENDENCIES
      git_pack
      git_oid
      git_tree
      platform_ports
      cluster
      crypto
  )
  target_include_directories(
    hfs_git_fetch
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
