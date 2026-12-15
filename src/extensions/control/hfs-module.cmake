if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME extension_control_spi
    TYPE STATIC_LIBRARY
    SOURCES dispatcher.cc
    MODULE_DEPENDENCIES platform_ports
  )
  target_include_directories(
    hfs_extension_control_spi
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
