hfs_add_cpp_module(
  NAME publication_core_contract
  TYPE TEST
  SOURCES publication_core_contract_test.cc
  MODULE_DEPENDENCIES file_core
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.publication_core_contract
    PROPERTIES LABELS "cpp;unit;publication;file-core" TIMEOUT 30
  )
endif()
