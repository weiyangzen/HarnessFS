if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME git_policy
    TYPE STATIC_LIBRARY
    SOURCES
      codeowners_engine.cc
      protected_branch_and_approvals.cc
    MODULE_DEPENDENCIES
      git_oid
      git_review
      git_publication
      git_tree
      platform_ports
      cluster
      crypto
  )
  target_include_directories(
    hfs_git_policy
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
