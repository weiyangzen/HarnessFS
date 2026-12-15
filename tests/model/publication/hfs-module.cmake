if(EXISTS "${HFS_REPOSITORY_ROOT}/model/publication/Cargo.toml")
  hfs_add_rust_tool(
    ROOT_RELATIVE
    NAME model_publication
    MANIFEST model/publication/Cargo.toml
  )
endif()
