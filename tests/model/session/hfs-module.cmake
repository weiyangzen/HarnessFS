if(EXISTS "${HFS_REPOSITORY_ROOT}/model/session/Cargo.toml")
  hfs_add_rust_tool(
    ROOT_RELATIVE
    NAME model_session
    MANIFEST model/session/Cargo.toml
  )
endif()
