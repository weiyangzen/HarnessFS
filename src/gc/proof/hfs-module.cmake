if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME gc_proof
    TYPE STATIC_LIBRARY
    SOURCES proof.cc
  )
  target_include_directories(
    hfs_gc_proof
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
