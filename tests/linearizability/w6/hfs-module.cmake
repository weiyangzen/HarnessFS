hfs_add_rust_tool(
  NAME w6_linearizability
  MANIFEST Cargo.toml
)

if(HFS_ENABLE_RUST AND HFS_BUILD_TESTING)
  set_tests_properties(
    rust.w6_linearizability
    PROPERTIES
      LABELS "rust;linearizability;w6;multicell;hfpt"
      TIMEOUT 120
  )
endif()

if(EXISTS "${HFS_REPOSITORY_ROOT}/model/w6/Cargo.toml" AND NOT TARGET hfs_rust_model_w6)
  hfs_add_rust_tool(
    ROOT_RELATIVE
    NAME model_w6
    MANIFEST model/w6/Cargo.toml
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
