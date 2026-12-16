if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)

  hfs_add_cpp_module(
    NAME raid_federation
    TYPE STATIC_LIBRARY
    SOURCES
      paged_hierarchical_roster.cc
      multi_cell_federation_coordinator.cc
    MODULE_DEPENDENCIES
      raid_placement
      raid_layout
      raid_geometry
      platform_ports
      crypto
  )
  target_include_directories(
    hfs_raid_federation
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_raid_federation PUBLIC Threads::Threads)
endif()
