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
    PROPERTIES LABELS "rust;unit;package;release;reproducibility"
               ENVIRONMENT "PYTHONDONTWRITEBYTECODE=1"
               TIMEOUT 180)
endif()
