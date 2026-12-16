if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME git_oid
    TYPE STATIC_LIBRARY
    SOURCES
      sha1dc.cc
      object_binding.cc
      git_projection.cc
    MODULE_DEPENDENCIES
      git_tree
      platform_ports
      cluster
      crypto
  )
  target_include_directories(
    hfs_git_oid
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
