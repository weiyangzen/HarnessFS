if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)

  hfs_add_cpp_module(
    NAME raid_advisor
    TYPE STATIC_LIBRARY
    SOURCES
      advisor_json.cc
      topology_advisor_engine.cc
      topology_advisor_truth.cc
    MODULE_DEPENDENCIES
      raid_append_q
      raid_transition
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
    hfs_raid_advisor
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_raid_advisor PUBLIC Threads::Threads)
endif()
