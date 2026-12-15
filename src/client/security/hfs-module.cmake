if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)

  hfs_add_cpp_module(
    NAME client_security
    TYPE STATIC_LIBRARY
    SOURCES security.cc
    MODULE_DEPENDENCIES cluster
  )
  target_include_directories(
    hfs_client_security
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_client_security PUBLIC Threads::Threads)
endif()
