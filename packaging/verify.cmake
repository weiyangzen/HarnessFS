foreach(required INPUT SIGNATURE PUBLIC_KEY)
  if(NOT DEFINED ${required} OR "${${required}}" STREQUAL "" OR
     NOT EXISTS "${${required}}")
    message(FATAL_ERROR "${required} must name an existing file")
  endif()
endforeach()
find_program(OPENSSL_EXECUTABLE NAMES openssl REQUIRED)
execute_process(
  COMMAND "${OPENSSL_EXECUTABLE}" dgst -sha256 -verify "${PUBLIC_KEY}"
          -signature "${SIGNATURE}" "${INPUT}"
  RESULT_VARIABLE status OUTPUT_VARIABLE output ERROR_VARIABLE error
)
if(NOT status EQUAL 0 OR NOT output MATCHES "Verified OK")
  message(FATAL_ERROR "Community package signature rejected: ${output}${error}")
endif()
