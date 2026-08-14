if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME community_bootstrap
    TYPE STATIC_LIBRARY
    SOURCES bootstrap.cc bootstrap_endpoint.cc
    MODULE_DEPENDENCIES control edition_admission_rpc edition_membership one_host
  )
  target_include_directories(
    hfs_community_bootstrap
    PUBLIC "${HFS_REPOSITORY_ROOT}"
  )
  find_file(
    HFS_C0039_SSL_LIBRARY NAMES libssl.so.3
    PATHS /lib /usr/lib PATH_SUFFIXES "${CMAKE_LIBRARY_ARCHITECTURE}"
    REQUIRED
  )
  find_file(
    HFS_C0039_CRYPTO_LIBRARY NAMES libcrypto.so.3
    PATHS /lib /usr/lib PATH_SUFFIXES "${CMAKE_LIBRARY_ARCHITECTURE}"
    REQUIRED
  )
  target_link_libraries(
    hfs_community_bootstrap
    PUBLIC "${HFS_C0039_SSL_LIBRARY}" "${HFS_C0039_CRYPTO_LIBRARY}"
  )

  function(hfs_c0039_install_daemon_endpoint)
    target_sources(
      hfs_hfsd
      PRIVATE
        "${HFS_REPOSITORY_ROOT}/src/control/extensions/HFS-C-0039/bootstrap_endpoint_daemon.cc"
    )
    target_link_libraries(hfs_hfsd PRIVATE hfs_community_bootstrap)
    target_include_directories(hfs_hfsd PRIVATE "${HFS_REPOSITORY_ROOT}")
  endfunction()
  cmake_language(DEFER CALL hfs_c0039_install_daemon_endpoint)
endif()
