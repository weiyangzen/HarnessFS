if(EXISTS "${HFS_REPOSITORY_ROOT}/model/replay/Cargo.toml")
  hfs_add_rust_tool(
    ROOT_RELATIVE
    NAME model_replay
    MANIFEST model/replay/Cargo.toml
  )
endif()
