if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME hfs
    TYPE EXECUTABLE
    SOURCES main.cc commands.cc
    MODULE_DEPENDENCIES control
  )

  target_include_directories(
    hfs_hfs
    PRIVATE "${HFS_REPOSITORY_ROOT}/include"
  )

  set_target_properties(hfs_hfs PROPERTIES OUTPUT_NAME hfs)
endif()
