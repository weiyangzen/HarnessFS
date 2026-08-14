hfs_add_cpp_module(
  NAME publication_model_conformance
  TYPE TEST
  SOURCES publication_model_conformance.cc
  MODULE_DEPENDENCIES file_durability
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.publication_model_conformance
    PROPERTIES LABELS "cpp;unit;publication;durability;publication-model;conformance"
               TIMEOUT 60
  )
endif()
