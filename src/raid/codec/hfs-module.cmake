if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)

  set(_hfs_raid_codec_locked_deps)
  get_property(_hfs_locked_names GLOBAL PROPERTY HFS_LOCKED_DEPENDENCY_NAMES)
  if("libisal" IN_LIST _hfs_locked_names)
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
      pkg_check_modules(_hfs_raid_probe_isal QUIET "libisal>=2.31.0" "libisal<3.0")
      if(_hfs_raid_probe_isal_FOUND)
        list(APPEND _hfs_raid_codec_locked_deps libisal)
      endif()
    endif()
  endif()

  hfs_add_cpp_module(
    NAME raid_codec
    TYPE STATIC_LIBRARY
    SOURCES
      axis_matrix_v22.cc
      product_erasure_codec.cc
    MODULE_DEPENDENCIES
      raid_geometry
      platform_ports
      crypto
    LOCKED_DEPENDENCIES
      ${_hfs_raid_codec_locked_deps}
  )
  target_include_directories(
    hfs_raid_codec
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(
    hfs_raid_codec
    PUBLIC Threads::Threads
    PRIVATE "${CMAKE_DL_LIBS}"
  )
  if(TARGET ISAL::isal)
    target_compile_definitions(hfs_raid_codec PRIVATE HFS_HAS_LIBISAL=1)
  endif()
endif()
