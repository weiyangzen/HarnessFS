if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  hfs_add_cpp_module(
    NAME reproduction_normalizer_contract
    TYPE TEST
    SOURCES normalizer_test.cc
    MODULE_DEPENDENCIES reproduction_normalizer
  )
  set_tests_properties(cpp.reproduction_normalizer_contract
    PROPERTIES LABELS "cpp;unit;package;release;reproducibility")
endif()
