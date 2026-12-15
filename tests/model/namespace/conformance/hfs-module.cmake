hfs_add_cpp_module(
  NAME namespace_model_conformance
  TYPE TEST
  SOURCES namespace_model_conformance.cc
  MODULE_DEPENDENCIES namespace_quota namespace_attributes namespace_handles namespace_core
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.namespace_model_conformance
    PROPERTIES LABELS "cpp;unit;namespace;model;conformance;crash;election" TIMEOUT 30
  )
endif()
