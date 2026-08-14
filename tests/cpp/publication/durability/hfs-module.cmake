hfs_add_cpp_module(
  NAME publication_durability_contract
  TYPE TEST
  SOURCES durability_contract_test.cc
  MODULE_DEPENDENCIES file_durability
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.publication_durability_contract
    PROPERTIES LABELS "cpp;unit;publication;durability;publication-model"
               TIMEOUT 60
  )
endif()
