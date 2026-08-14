if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME reproduction_normalizer
    TYPE STATIC_LIBRARY
    SOURCES normalizer.cc
  )
  target_include_directories(hfs_reproduction_normalizer PUBLIC
    "${HFS_ACTIVE_MODULE_DIRECTORY}")

  hfs_add_cpp_module(
    NAME normalize
    TYPE EXECUTABLE
    SOURCES main.cc
    MODULE_DEPENDENCIES reproduction_normalizer
  )
  set_target_properties(hfs_normalize PROPERTIES OUTPUT_NAME hfs-normalize)
endif()

hfs_add_rust_tool(
  NAME community_reproduce
  MANIFEST Cargo.toml
)

if(HFS_ENABLE_RUST AND HFS_BUILD_TESTING)
  set_tests_properties(rust.community_reproduce
    PROPERTIES LABELS "rust;unit;package;release;reproducibility" TIMEOUT 180)
endif()

# A public source-tag export contains no ignored Python bytecode.  Keep the
# validation suite from making the source tree diverge before release metadata
# verification runs; build output belongs in the fresh build root, not beside
# source files.
function(hfs_reproduction_disable_python_bytecode)
  get_property(test_names DIRECTORY "${CMAKE_SOURCE_DIR}" PROPERTY TESTS)
  foreach(test_name IN LISTS test_names)
    get_property(test_environment TEST "${test_name}" PROPERTY ENVIRONMENT)
    list(APPEND test_environment "PYTHONDONTWRITEBYTECODE=1")
    set_tests_properties("${test_name}" PROPERTIES ENVIRONMENT "${test_environment}")
  endforeach()
endfunction()

# This module is discovered immediately before the release-metadata module;
# defer until the top-level directory has registered every test.
cmake_language(DEFER CALL hfs_reproduction_disable_python_bytecode)
