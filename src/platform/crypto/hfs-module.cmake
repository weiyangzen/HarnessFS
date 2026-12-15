if(HFS_ENABLE_CPP)
  find_package(blake3 1.8.2 CONFIG QUIET)
  set(_hfs_crypto_locked_deps openssl)
  if(TARGET BLAKE3::blake3)
    list(APPEND _hfs_crypto_locked_deps libblake3)
  endif()

  hfs_add_cpp_module(
    NAME crypto
    TYPE STATIC_LIBRARY
    SOURCES
      crc32c.cc
      blake3.cc
      openssl_evp.cc
    LOCKED_DEPENDENCIES ${_hfs_crypto_locked_deps}
  )
  target_include_directories(hfs_crypto PUBLIC "${HFS_REPOSITORY_ROOT}/include")
  if(TARGET BLAKE3::blake3)
    target_compile_definitions(hfs_crypto PRIVATE HFS_HAS_LIBBLAKE3=1)
  endif()
endif()

hfs_add_rust_tool(
  NAME hfs_hash
  MANIFEST hfs-hash/Cargo.toml
)
