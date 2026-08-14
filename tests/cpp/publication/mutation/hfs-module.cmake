hfs_add_cpp_module(
  NAME publication_mutation_contract
  TYPE TEST
  SOURCES mutation_contract_test.cc
  MODULE_DEPENDENCIES file_mutation
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.publication_mutation_contract
    PROPERTIES LABELS "cpp;unit;publication;mutation" TIMEOUT 60
  )
endif()
