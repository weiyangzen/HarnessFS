if(EXISTS "${HFS_REPOSITORY_ROOT}/benchmarks/analysis/Cargo.toml")
  hfs_add_rust_tool(
    ROOT_RELATIVE
    NAME benchmark_analysis
    MANIFEST benchmarks/analysis/Cargo.toml
  )
endif()

if(HFS_ENABLE_RUST AND HFS_BUILD_TESTING)
  set_tests_properties(
    rust.benchmark_analysis
    PROPERTIES LABELS "rust;unit;benchmark;analysis;community-production" TIMEOUT 300
  )
endif()
