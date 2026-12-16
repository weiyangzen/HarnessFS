if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)

  hfs_add_cpp_module(
    NAME raid_layout
    TYPE STATIC_LIBRARY
    SOURCES
      merkle_trees.cc
      packed_container.cc
      stripe_layout_and_receipts.cc
    MODULE_DEPENDENCIES
      raid_geometry
      platform_ports
      crypto
  )
  target_include_directories(
    hfs_raid_layout
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_raid_layout PUBLIC Threads::Threads)
endif()
