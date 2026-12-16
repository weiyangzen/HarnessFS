if(NOT TARGET hfs_rust_model_w6)
  hfs_add_rust_tool(
    NAME model_w6
    MANIFEST Cargo.toml
  )
  if(HFS_ENABLE_RUST AND HFS_BUILD_TESTING)
    set_tests_properties(
      rust.model_w6
      PROPERTIES
        LABELS "rust;model;w6;formal-model"
        TIMEOUT 120
    )
  endif()
endif()
