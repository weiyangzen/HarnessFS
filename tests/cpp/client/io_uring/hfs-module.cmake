hfs_add_cpp_module(
  NAME client_io_uring_contract
  TYPE TEST
  SOURCES io_uring_contract_test.cc
  MODULE_DEPENDENCIES client_io_uring client_mount
)
if(TARGET hfs_client_io_uring_contract)
  target_include_directories(
    hfs_client_io_uring_contract
    PRIVATE "${HFS_REPOSITORY_ROOT}/src/client/io_uring"
            "${HFS_REPOSITORY_ROOT}/src/client/fast_path_dispatch"
  )
endif()

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.client_io_uring_contract
    PROPERTIES LABELS "cpp;unit;client-io-uring;fast-path" TIMEOUT 30
  )
endif()
