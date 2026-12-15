if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)
  hfs_add_cpp_module(
    NAME placement
    TYPE STATIC_LIBRARY
    SOURCES planner.cc resolver.cc
    MODULE_DEPENDENCIES platform_ports crypto
  )
  target_include_directories(
    hfs_placement
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_placement PUBLIC Threads::Threads)
endif()
