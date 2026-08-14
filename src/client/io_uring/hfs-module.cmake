if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)
  hfs_add_cpp_module(
    NAME client_io_uring
    TYPE STATIC_LIBRARY
    SOURCES io_uring.cc ../fast_path_dispatch/HFS-C-0042.cc
    MODULE_DEPENDENCIES client_core
  )
  target_include_directories(
    hfs_client_io_uring
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
    PRIVATE "${HFS_ACTIVE_MODULE_DIRECTORY}"
            "${HFS_REPOSITORY_ROOT}/src/client/fast_path_dispatch"
  )
  target_link_libraries(hfs_client_io_uring PRIVATE Threads::Threads
                        "${CMAKE_DL_LIBS}")
endif()
