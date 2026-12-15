hfs_add_cpp_module(
  NAME model_trace_emitter
  TYPE EXECUTABLE
  SOURCES trace_emitter.cc
  MODULE_DEPENDENCIES cluster_harness wal format crypto
)

if(HFS_ENABLE_CPP)
  target_include_directories(
    hfs_model_trace_emitter
    PRIVATE "${HFS_REPOSITORY_ROOT}" "${HFS_REPOSITORY_ROOT}/include"
  )
endif()

hfs_add_cpp_module(
  NAME model_trace_emitter_test
  TYPE TEST
  SOURCES trace_emitter_self_test.cc
  MODULE_DEPENDENCIES cluster_harness wal format crypto
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  target_include_directories(
    hfs_model_trace_emitter_test
    PRIVATE "${HFS_REPOSITORY_ROOT}" "${HFS_REPOSITORY_ROOT}/include"
  )
endif()

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.model_trace_emitter_test
    PROPERTIES LABELS "cpp;unit;model;trace" TIMEOUT 60
  )
endif()
