if(EXISTS "${HFS_REPOSITORY_ROOT}/model/core/Cargo.toml")
  hfs_add_rust_tool(
    ROOT_RELATIVE
    NAME model_core
    MANIFEST model/core/Cargo.toml
  )
endif()
