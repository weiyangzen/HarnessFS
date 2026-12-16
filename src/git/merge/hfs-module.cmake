if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME git_merge
    TYPE STATIC_LIBRARY
    SOURCES
      diff3_text_merger.cc
      merkle_tree_merge.cc
    MODULE_DEPENDENCIES
      git_review
      git_publication
      git_tree
      platform_ports
      cluster
      crypto
  )
  target_include_directories(
    hfs_git_merge
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
