hfs_add_cpp_module(
  NAME client_io_uring_contract
  TYPE TEST
  SOURCES io_uring_contract_test.cc
  MODULE_DEPENDENCIES client_io_uring client_mount client_core
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.client_io_uring_contract
    PROPERTIES LABELS "cpp;unit;client-io-uring;fast-path" TIMEOUT 30
  )
endif()
