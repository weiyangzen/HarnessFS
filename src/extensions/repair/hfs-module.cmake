if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME repair_extension_abi
    TYPE STATIC_LIBRARY
    SOURCES extension.cc
    MODULE_DEPENDENCIES platform_ports
  )
  target_include_directories(
    hfs_repair_extension_abi
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
