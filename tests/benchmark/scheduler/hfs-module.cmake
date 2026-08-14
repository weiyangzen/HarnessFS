if(EXISTS "${HFS_REPOSITORY_ROOT}/benchmarks/scheduler/Cargo.toml")
  hfs_add_rust_tool(
    ROOT_RELATIVE
    NAME benchmark_scheduler
    MANIFEST benchmarks/scheduler/Cargo.toml
  )
endif()

if(HFS_ENABLE_RUST AND HFS_BUILD_TESTING)
  set_tests_properties(
    rust.benchmark_scheduler
    PROPERTIES LABELS "rust;unit;fault;community-production;benchmark" TIMEOUT 300
  )
endif()
