if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME git_review
    TYPE STATIC_LIBRARY
    SOURCES
      sshsig_and_hfev.cc
      review_anchor.cc
    MODULE_DEPENDENCIES
      git_publication
      git_tree
      platform_ports
      cluster
      crypto
  )
  target_include_directories(
    hfs_git_review
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
