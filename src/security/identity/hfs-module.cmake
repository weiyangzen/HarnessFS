if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME security_identity
    TYPE STATIC_LIBRARY
    SOURCES identity.cc
    MODULE_DEPENDENCIES security_ca
  )
  target_include_directories(
    hfs_security_identity
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
