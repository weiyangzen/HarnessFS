if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)

  hfs_add_cpp_module(
    NAME raid_append_q
    TYPE STATIC_LIBRARY
    SOURCES
      append_drop_q_validator.cc
      append_drop_q_mapper.cc
    MODULE_DEPENDENCIES
      raid_transition
      raid_placement
      raid_layout
      raid_codec
      raid_geometry
      platform_ports
      crypto
  )
  target_include_directories(
    hfs_raid_append_q
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_raid_append_q PUBLIC Threads::Threads)
endif()
