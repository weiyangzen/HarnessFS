if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)

  hfs_add_cpp_module(
    NAME raid_placement
    TYPE STATIC_LIBRARY
    SOURCES
      domain_occupancy_verifier.cc
      orthogonal_placement_resolver.cc
    MODULE_DEPENDENCIES
      raid_layout
      raid_repair
      raid_geometry
      platform_ports
      crypto
  )
  target_include_directories(
    hfs_raid_placement
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_raid_placement PUBLIC Threads::Threads)
endif()
