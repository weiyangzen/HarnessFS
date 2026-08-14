if(EXISTS "${HFS_REPOSITORY_ROOT}/model/namespace/Cargo.toml")
  hfs_add_rust_tool(
    ROOT_RELATIVE
    NAME model_namespace
    MANIFEST model/namespace/Cargo.toml
  )
endif()
