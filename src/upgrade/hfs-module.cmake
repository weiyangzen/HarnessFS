if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME community_upgrade
    TYPE STATIC_LIBRARY
    SOURCES
      community_upgrade.cc
      package_manifest.cc
      feature_gate.cc
      record_store.cc
      rolling_upgrade.cc
    MODULE_DEPENDENCIES format crypto wal cluster platform_ports
  )
  target_include_directories(
    hfs_community_upgrade
    PUBLIC
      "${HFS_REPOSITORY_ROOT}"
      "${HFS_REPOSITORY_ROOT}/include"
  )

  hfs_add_cpp_module(
    NAME upgrade
    TYPE INTERFACE_LIBRARY
    MODULE_DEPENDENCIES community_upgrade
  )
endif()
