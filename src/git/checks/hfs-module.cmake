if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME git_checks
    TYPE STATIC_LIBRARY
    SOURCES
      ci_receipts_and_leases.cc
      transactional_outbox.cc
    MODULE_DEPENDENCIES
      git_policy
      git_review
      git_publication
      git_oid
      git_tree
      platform_ports
      cluster
      crypto
  )
  target_include_directories(
    hfs_git_checks
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
