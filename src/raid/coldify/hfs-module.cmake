if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)

  hfs_add_cpp_module(
    NAME raid_coldify
    TYPE STATIC_LIBRARY
    SOURCES
      durability_and_wa_telemetry.cc
      hfpc_liveness_tracker.cc
      hot_to_cold_coalescer.cc
    MODULE_DEPENDENCIES
      raid_placement
      raid_layout
      raid_codec
      raid_geometry
      platform_ports
      crypto
  )
  target_include_directories(
    hfs_raid_coldify
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_raid_coldify PUBLIC Threads::Threads)
endif()
