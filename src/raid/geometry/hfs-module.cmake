if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)

  hfs_add_cpp_module(
    NAME raid_geometry
    TYPE STATIC_LIBRARY
    SOURCES
      product_geometry.cc
      edition_policy.cc
    MODULE_DEPENDENCIES
      platform_ports
      crypto
  )
  target_include_directories(
    hfs_raid_geometry
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_raid_geometry PUBLIC Threads::Threads)
endif()
