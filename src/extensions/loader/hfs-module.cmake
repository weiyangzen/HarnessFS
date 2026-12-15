if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME extension_loader
    TYPE STATIC_LIBRARY
    SOURCES signed_loader.cc
    MODULE_DEPENDENCIES crypto
  )
  target_include_directories(
    hfs_extension_loader
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_extension_loader PRIVATE "${CMAKE_DL_LIBS}")
endif()
