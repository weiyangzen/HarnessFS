if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)
  hfs_add_cpp_module(
    NAME extension_retention
    TYPE STATIC_LIBRARY
    SOURCES dispatcher.cc
  )
  target_include_directories(
    hfs_extension_retention
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_extension_retention PUBLIC Threads::Threads)
endif()
