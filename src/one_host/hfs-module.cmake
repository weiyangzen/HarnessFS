if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME one_host
    TYPE STATIC_LIBRARY
    SOURCES assembly.cc
    MODULE_DEPENDENCIES
      client_core namespace_core file_core manifest locator_journal
      store_recovery store_index store_segment
  )
  target_include_directories(
    hfs_one_host
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
