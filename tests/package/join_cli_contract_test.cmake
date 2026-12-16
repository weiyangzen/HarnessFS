foreach(required HFS_CLI HFS_TEST_ROOT)
  if(NOT DEFINED ${required} OR "${${required}}" STREQUAL "")
    message(FATAL_ERROR "${required} is required")
  endif()
endforeach()

file(REMOVE_RECURSE "${HFS_TEST_ROOT}")
file(MAKE_DIRECTORY "${HFS_TEST_ROOT}")

# 1. Raw --token on CLI argv must fail closed with exit code 2 (SEC-008/SEC-009).
execute_process(
  COMMAND "${HFS_CLI}" join 127.0.0.1:1 --token argv-secret-must-fail
          --disk /dev/nvme1n1 --identity node-2 --role storage
          --current-storage 1 --plan
  RESULT_VARIABLE argv_status OUTPUT_VARIABLE argv_out ERROR_VARIABLE argv_err
)
if(NOT argv_status EQUAL 2 OR NOT argv_err MATCHES "--token-file")
  message(FATAL_ERROR "CLI accepted forbidden --token on argv: rc=${argv_status} err=${argv_err}")
endif()

# 2. Symlink --token-file must fail closed via O_NOFOLLOW.
set(tok_real "${HFS_TEST_ROOT}/token.secret")
set(tok_link "${HFS_TEST_ROOT}/token.symlink")
file(WRITE "${tok_real}" "hfs-join-v1:test-id:0123456789abcdef0123456789abcdef0123456789abcdef\n")
file(CREATE_LINK "${tok_real}" "${tok_link}" SYMBOLIC)
execute_process(
  COMMAND "${HFS_CLI}" join 127.0.0.1:1 --token-file "${tok_link}"
          --disk /dev/nvme1n1 --identity node-2 --role storage
          --current-storage 1 --plan
  RESULT_VARIABLE sym_status OUTPUT_VARIABLE sym_out ERROR_VARIABLE sym_err
)
if(NOT sym_status EQUAL 2)
  message(FATAL_ERROR "symlink --token-file was not rejected: rc=${sym_status}")
endif()

# 3. Unreachable join endpoint must fail closed on --plan without leaking secret.
execute_process(
  COMMAND "${HFS_CLI}" join 127.0.0.1:1 --token-file "${tok_real}"
          --disk /dev/nvme1n1 --identity node-2 --role storage
          --current-storage 1 --plan
  RESULT_VARIABLE net_status OUTPUT_VARIABLE net_out ERROR_VARIABLE net_err
)
if(net_status EQUAL 0 OR
   net_out MATCHES "0123456789abcdef0123456789abcdef" OR
   net_err MATCHES "0123456789abcdef0123456789abcdef")
  message(FATAL_ERROR "unreachable join --plan did not fail closed cleanly: rc=${net_status}")
endif()
