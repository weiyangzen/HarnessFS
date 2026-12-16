include_guard(GLOBAL)

# Wave-6 Build Dependency & Qualification Policy Hook (PLT-014, zero deferred CMake hooks).
set(HFS_W6_FORBIDDEN_BLOAT_REGEX
    "(^|[^a-z0-9])(gf2_16|gf16|gf256_16|gf2p16|leopard|jerasure|cauchy_16|reed_solomon_16|frost|bls|threshold|tss|dkg|tendermint|cometbft|hotstuff|pbft|bft)([^a-z0-9]|$)")

function(_hfs_w6_opt_json_string json_doc section index field default_value output_var)
  string(JSON field_type ERROR_VARIABLE json_error TYPE "${json_doc}" wave6 "${section}" ${index} "${field}")
  if(json_error OR field_type STREQUAL "NULL")
    set("${output_var}" "${default_value}" PARENT_SCOPE)
    return()
  endif()
  string(JSON value ERROR_VARIABLE json_error GET "${json_doc}" wave6 "${section}" ${index} "${field}")
  if(json_error OR value STREQUAL "")
    set("${output_var}" "${default_value}" PARENT_SCOPE)
    return()
  endif()
  set("${output_var}" "${value}" PARENT_SCOPE)
endfunction()

function(_hfs_w6_reject_bloat label candidate)
  string(TOLOWER "${candidate}" lower_candidate)
  if(lower_candidate MATCHES "${HFS_W6_FORBIDDEN_BLOAT_REGEX}")
    message(FATAL_ERROR
      "Wave-6 dependency policy violation: forbidden GF(2^16) or threshold-crypto/BFT bloat detected in ${label}: ")
  endif()
endfunction()

function(hfs_w6_validate_dependency_lock lock_path)
  if(NOT EXISTS "${lock_path}")
    message(FATAL_ERROR "Wave-6 dependency lock is missing: ${lock_path}")
  endif()
  file(READ "${lock_path}" lock_json)

  string(JSON root_schema ERROR_VARIABLE json_error GET "${lock_json}" schema_version)
  if(json_error OR NOT root_schema EQUAL 1)
    message(FATAL_ERROR "dependencies.v1.json must declare schema_version 1")
  endif()

  string(JSON w6_schema ERROR_VARIABLE json_error GET "${lock_json}" wave6 schema_version)
  if(json_error OR NOT w6_schema EQUAL 1)
    message(FATAL_ERROR "dependencies.v1.json wave6 section must declare schema_version 1")
  endif()

  string(JSON w6_erasure ERROR_VARIABLE json_error GET "${lock_json}" wave6 policy erasure_field)
  if(json_error OR NOT w6_erasure STREQUAL "GF(2^8)")
    message(FATAL_ERROR "Wave-6 policy must lock erasure_field to GF(2^8), got ")
  endif()

  string(JSON w6_reused_erasure ERROR_VARIABLE json_error GET "${lock_json}" wave6 policy reused_erasure_library)
  if(json_error OR NOT w6_reused_erasure STREQUAL "libisal")
    message(FATAL_ERROR "Wave-6 policy must reuse libisal for GF(2^8) erasure coding")
  endif()

  string(JSON forbid_gf16 ERROR_VARIABLE json_error GET "${lock_json}" wave6 policy forbid_gf2_16)
  if(json_error OR NOT forbid_gf16)
    message(FATAL_ERROR "Wave-6 policy must enforce forbid_gf2_16=true")
  endif()

  string(JSON forbid_bft ERROR_VARIABLE json_error GET "${lock_json}" wave6 policy forbid_threshold_crypto_bft)
  if(json_error OR NOT forbid_bft)
    message(FATAL_ERROR "Wave-6 policy must enforce forbid_threshold_crypto_bft=true")
  endif()

  string(JSON w6_net ERROR_VARIABLE json_error GET "${lock_json}" wave6 policy network_during_profiles)
  if(json_error OR w6_net)
    message(FATAL_ERROR "Wave-6 policy must set network_during_profiles=false")
  endif()

  # Scan v2.0 cpp pins for libisal presence and zero forbidden bloat.
  set(base_names)
  set(base_libisal_version "")
  set(base_libisal_sha256 "")
  string(JSON base_count ERROR_VARIABLE json_error LENGTH "${lock_json}" cpp)
  if(json_error OR base_count LESS 6)
    message(FATAL_ERROR "dependencies.v1.json must retain all six v2.0 cpp pins")
  endif()
  math(EXPR base_last "${base_count} - 1")
  foreach(idx RANGE 0 ${base_last})
    string(JSON b_name GET "${lock_json}" cpp ${idx} name)
    string(JSON b_pkg GET "${lock_json}" cpp ${idx} package)
    string(JSON b_target GET "${lock_json}" cpp ${idx} target)
    string(JSON b_src GET "${lock_json}" cpp ${idx} source)
    _hfs_w6_reject_bloat("cpp[${idx}].name" "${b_name}")
    _hfs_w6_reject_bloat("cpp[${idx}].package" "${b_pkg}")
    _hfs_w6_reject_bloat("cpp[${idx}].target" "${b_target}")
    _hfs_w6_reject_bloat("cpp[${idx}].source" "${b_src}")
    list(APPEND base_names "${b_name}")
    if(b_name STREQUAL "libisal")
      string(JSON base_libisal_version GET "${lock_json}" cpp ${idx} version)
      string(JSON base_libisal_sha256 GET "${lock_json}" cpp ${idx} sha256)
    endif()
  endforeach()
  if(base_libisal_version STREQUAL "" OR base_libisal_sha256 STREQUAL "")
    message(FATAL_ERROR "Wave-6 requires pinned v2.0 libisal in cpp[]")
  endif()

  # Verify wave6.reused_cpp explicitly binds pinned libisal for GF(2^8).
  string(JSON reused_count ERROR_VARIABLE json_error LENGTH "${lock_json}" wave6 reused_cpp)
  if(json_error OR reused_count LESS 1)
    message(FATAL_ERROR "dependencies.v1.json wave6.reused_cpp must bind libisal")
  endif()
  set(found_reused_isal FALSE)
  math(EXPR reused_last "${reused_count} - 1")
  foreach(idx RANGE 0 ${reused_last})
    string(JSON r_name GET "${lock_json}" wave6 reused_cpp ${idx} name)
    string(JSON r_ver GET "${lock_json}" wave6 reused_cpp ${idx} version)
    string(JSON r_sha GET "${lock_json}" wave6 reused_cpp ${idx} sha256)
    string(JSON r_field GET "${lock_json}" wave6 reused_cpp ${idx} erasure_field)
    if(r_name STREQUAL "libisal")
      if(NOT r_ver STREQUAL base_libisal_version OR NOT r_sha STREQUAL base_libisal_sha256)
        message(FATAL_ERROR "wave6.reused_cpp libisal pin does not match v2.0 cpp libisal pin")
      endif()
      if(NOT r_field STREQUAL "GF(2^8)")
        message(FATAL_ERROR "wave6.reused_cpp libisal must declare erasure_field GF(2^8)")
      endif()
      set(found_reused_isal TRUE)
    endif()
  endforeach()
  if(NOT found_reused_isal)
    message(FATAL_ERROR "wave6.reused_cpp is missing libisal GF(2^8) binding")
  endif()

  # Validate wave6.cpp additions (strict allowlist: zlib, sha1dc) and register global lock properties.
  string(JSON w6_count ERROR_VARIABLE json_error LENGTH "${lock_json}" wave6 cpp)
  if(json_error OR w6_count LESS 2)
    message(FATAL_ERROR "dependencies.v1.json wave6.cpp must pin zlib and sha1dc")
  endif()

  get_property(existing_names GLOBAL PROPERTY HFS_LOCKED_DEPENDENCY_NAMES)
  set(w6_names)
  set(w6_allowed zlib sha1dc)
  math(EXPR w6_last "${w6_count} - 1")
  foreach(idx RANGE 0 ${w6_last})
    foreach(field name provider package version target sha256 license source source_obligation wave6_role)
      string(JSON val ERROR_VARIABLE json_error GET "${lock_json}" wave6 cpp ${idx} "${field}")
      if(json_error OR val STREQUAL "")
        message(FATAL_ERROR "Wave-6 C++ dependency ${idx} is missing ")
      endif()
      set("w6_${field}" "${val}")
    endforeach()

    if(NOT w6_name IN_LIST w6_allowed)
      message(FATAL_ERROR "unapproved Wave-6 C++ dependency  (allowed: zlib, sha1dc)")
    endif()
    if(w6_name IN_LIST w6_names OR w6_name IN_LIST base_names)
      message(FATAL_ERROR "duplicate Wave-6 C++ dependency ")
    endif()
    if(w6_source MATCHES "\\.invalid")
      message(FATAL_ERROR "Wave-6 dependency  uses a disallowed source URI")
    endif()
    if(NOT w6_sha256 MATCHES "^[0-9a-f]{64}$")
      message(FATAL_ERROR "Wave-6 dependency  must provide a lowercase 64-hex sha256")
    endif()
    if(NOT w6_provider MATCHES "^(cmake-config|cmake-module|pkg-config|static-archive)$")
      message(FATAL_ERROR "Wave-6 dependency  has invalid provider ")
    endif()
    _hfs_w6_reject_bloat("wave6.cpp[${idx}].name" "${w6_name}")
    _hfs_w6_reject_bloat("wave6.cpp[${idx}].package" "${w6_package}")
    _hfs_w6_reject_bloat("wave6.cpp[${idx}].target" "${w6_target}")
    _hfs_w6_reject_bloat("wave6.cpp[${idx}].source" "${w6_source}")

    if(w6_name STREQUAL "zlib" AND NOT w6_license STREQUAL "Zlib")
      message(FATAL_ERROR "Wave-6 zlib must declare Zlib SPDX license")
    endif()
    if(w6_name STREQUAL "sha1dc" AND NOT w6_license STREQUAL "MIT")
      message(FATAL_ERROR "Wave-6 sha1dc must declare MIT SPDX license")
    endif()

    _hfs_w6_opt_json_string("${lock_json}" cpp ${idx} version_mode "exact" w6_version_mode)
    _hfs_w6_opt_json_string("${lock_json}" cpp ${idx} link_mode "any" w6_link_mode)
    _hfs_w6_opt_json_string("${lock_json}" cpp ${idx} platform "all" w6_platform)
    _hfs_w6_opt_json_string("${lock_json}" cpp ${idx} header "" w6_header)

    set(w6_archives)
    string(JSON archives_type ERROR_VARIABLE json_error TYPE "${lock_json}" wave6 cpp ${idx} archive_names)
    if(NOT json_error AND archives_type STREQUAL "ARRAY")
      string(JSON archives_len LENGTH "${lock_json}" wave6 cpp ${idx} archive_names)
      if(archives_len GREATER 0)
        math(EXPR archives_last "${archives_len} - 1")
        foreach(a_idx RANGE 0 ${archives_last})
          string(JSON a_val GET "${lock_json}" wave6 cpp ${idx} archive_names ${a_idx})
          list(APPEND w6_archives "${a_val}")
        endforeach()
      endif()
    endif()

    list(APPEND w6_names "${w6_name}")
    if(NOT w6_name IN_LIST existing_names)
      list(APPEND existing_names "${w6_name}")
    endif()
    set_property(GLOBAL PROPERTY "HFS_LOCK_${w6_name}_PROVIDER" "${w6_provider}")
    set_property(GLOBAL PROPERTY "HFS_LOCK_${w6_name}_PACKAGE" "${w6_package}")
    set_property(GLOBAL PROPERTY "HFS_LOCK_${w6_name}_VERSION" "${w6_version}")
    set_property(GLOBAL PROPERTY "HFS_LOCK_${w6_name}_TARGET" "${w6_target}")
    set_property(GLOBAL PROPERTY "HFS_LOCK_${w6_name}_VERSION_MODE" "${w6_version_mode}")
    set_property(GLOBAL PROPERTY "HFS_LOCK_${w6_name}_LINK_MODE" "${w6_link_mode}")
    set_property(GLOBAL PROPERTY "HFS_LOCK_${w6_name}_PLATFORM" "${w6_platform}")
    set_property(GLOBAL PROPERTY "HFS_LOCK_${w6_name}_HEADER" "${w6_header}")
    set_property(GLOBAL PROPERTY "HFS_LOCK_${w6_name}_ARCHIVES" "${w6_archives}")
  endforeach()

  foreach(req_name IN LISTS w6_allowed)
    if(NOT req_name IN_LIST w6_names)
      message(FATAL_ERROR "dependencies.v1.json wave6.cpp is missing required pin ")
    endif()
  endforeach()

  set_property(GLOBAL PROPERTY HFS_W6_LOCKED_DEPENDENCY_NAMES "${w6_names}")
  set_property(GLOBAL PROPERTY HFS_LOCKED_DEPENDENCY_NAMES "${existing_names}")
endfunction()

function(hfs_w6_register_policy_tests)
  if(NOT HFS_BUILD_TESTING)
    return()
  endif()
  if(NOT DEFINED HFS_PYTHON3_EXECUTABLE OR HFS_PYTHON3_EXECUTABLE STREQUAL "")
    find_program(HFS_PYTHON3_EXECUTABLE NAMES python3 REQUIRED)
  endif()
  add_test(
    NAME build.w6_deps_policy
    COMMAND "${HFS_PYTHON3_EXECUTABLE}"
            "${HFS_WAVE6_TOOLS_DIR}/validate_w6_deps.py"
            --repo-root "${HFS_REPOSITORY_ROOT}"
            --json
  )
  set_tests_properties(build.w6_deps_policy
                       PROPERTIES LABELS "build-contract;w6" TIMEOUT 60)

  add_test(
    NAME build.w6_qualification_profiles
    COMMAND "${HFS_PYTHON3_EXECUTABLE}"
            "${HFS_WAVE6_TOOLS_DIR}/validate_qualification_profiles.py"
            --repo-root "${HFS_REPOSITORY_ROOT}"
            --json
  )
  set_tests_properties(build.w6_qualification_profiles
                       PROPERTIES LABELS "build-contract;w6" TIMEOUT 120)

  add_test(
    NAME build.w6_module_boundaries_m060
    COMMAND "${HFS_PYTHON3_EXECUTABLE}"
            "${HFS_BUILD_TOOLS_DIR}/verify_module_boundaries.py"
            --repo-root "${HFS_REPOSITORY_ROOT}"
            --milestone M-060
            --json
  )
  set_tests_properties(build.w6_module_boundaries_m060
                       PROPERTIES LABELS "build-contract;w6" TIMEOUT 120)
endfunction()

if(NOT HFS_W6_POLICY_LIBRARY_ONLY)
  if(DEFINED HFS_BUILD_TOOLS_DIR AND EXISTS "${HFS_BUILD_TOOLS_DIR}/dependencies.v1.json")
    hfs_w6_validate_dependency_lock("${HFS_BUILD_TOOLS_DIR}/dependencies.v1.json")
    hfs_w6_register_policy_tests()
  endif()
endif()
