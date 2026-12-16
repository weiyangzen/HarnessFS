if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)

  hfs_add_cpp_module(
    NAME raid_transition
    TYPE STATIC_LIBRARY
    SOURCES
      hfpt_phase_table_and_headroom.cc
      online_transition_engine.cc
    MODULE_DEPENDENCIES
      raid_federation
      raid_coldify
      raid_placement
      raid_layout
      raid_repair
      raid_codec
      raid_geometry
      platform_ports
      crypto
  )
  target_include_directories(
    hfs_raid_transition
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_raid_transition PUBLIC Threads::Threads)
endif()
