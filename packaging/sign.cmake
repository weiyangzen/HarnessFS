foreach(required INPUT PRIVATE_KEY SIGNATURE PUBLIC_KEY)
  if(NOT DEFINED ${required} OR "${${required}}" STREQUAL "")
    message(FATAL_ERROR "${required} is required")
  endif()
endforeach()
if(NOT EXISTS "${INPUT}" OR NOT EXISTS "${PRIVATE_KEY}")
  message(FATAL_ERROR "package and private key must exist")
endif()
find_program(OPENSSL_EXECUTABLE NAMES openssl REQUIRED)
execute_process(
  COMMAND "${OPENSSL_EXECUTABLE}" pkey -in "${PRIVATE_KEY}" -pubout
          -out "${PUBLIC_KEY}"
  RESULT_VARIABLE public_status ERROR_VARIABLE public_error
)
if(NOT public_status EQUAL 0)
  message(FATAL_ERROR "public-key derivation failed: ${public_error}")
endif()
execute_process(
  COMMAND "${OPENSSL_EXECUTABLE}" dgst -sha256 -sign "${PRIVATE_KEY}"
          -out "${SIGNATURE}" "${INPUT}"
  RESULT_VARIABLE sign_status ERROR_VARIABLE sign_error
)
if(NOT sign_status EQUAL 0)
  message(FATAL_ERROR "package signing failed: ${sign_error}")
endif()
execute_process(
  COMMAND "${OPENSSL_EXECUTABLE}" dgst -sha256 -verify "${PUBLIC_KEY}"
          -signature "${SIGNATURE}" "${INPUT}"
  RESULT_VARIABLE verify_status OUTPUT_QUIET ERROR_VARIABLE verify_error
)
if(NOT verify_status EQUAL 0)
  message(FATAL_ERROR "new signature did not verify: ${verify_error}")
endif()
