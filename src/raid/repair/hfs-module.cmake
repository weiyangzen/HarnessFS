if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)

  hfs_add_cpp_module(
    NAME raid_repair
    TYPE STATIC_LIBRARY
    SOURCES
      peeling_and_residual_decoder.cc
      repair_scheduler.cc
    MODULE_DEPENDENCIES
      raid_codec
      raid_geometry
      platform_ports
      crypto
  )
  target_include_directories(
    hfs_raid_repair
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_raid_repair PUBLIC Threads::Threads)
endif()
