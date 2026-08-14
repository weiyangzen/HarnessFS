if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME quota_admission
    TYPE STATIC_LIBRARY
    SOURCES admission.cc ../../namespace/quota_integration/HFS-C-0084.cc
    MODULE_DEPENDENCIES
      client_statfs
      namespace_quota
      namespace_handles
      quota_reserve
  )
  target_include_directories(
    hfs_quota_admission
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
