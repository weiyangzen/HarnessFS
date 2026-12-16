foreach(required HFS_CLI HFS_DAEMON HFS_PACKAGING HFS_TEST_ROOT HFS_CMAKE_COMMAND)
  if(NOT DEFINED ${required} OR "${${required}}" STREQUAL "")
    message(FATAL_ERROR "${required} is required")
  endif()
endforeach()
find_program(OPENSSL_EXECUTABLE NAMES openssl REQUIRED)
find_program(DPKG_DEB_EXECUTABLE NAMES dpkg-deb REQUIRED)
find_program(DPKG_EXECUTABLE NAMES dpkg REQUIRED)
find_program(DPKG_QUERY_EXECUTABLE NAMES dpkg-query REQUIRED)
find_package(Python3 COMPONENTS Interpreter REQUIRED)
file(REMOVE_RECURSE "${HFS_TEST_ROOT}")
file(MAKE_DIRECTORY "${HFS_TEST_ROOT}")

function(build_deb name version output)
  set(tree "${HFS_TEST_ROOT}/${name}")
  execute_process(
    COMMAND "${HFS_CMAKE_COMMAND}" -E env LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=0
            "${HFS_CMAKE_COMMAND}" -S "${HFS_PACKAGING}" -B "${tree}"
            "-DHFS_CLI=${HFS_CLI}" "-DHFS_DAEMON=${HFS_DAEMON}"
            "-DHFS_PACKAGE_VERSION=${version}"
    RESULT_VARIABLE configure_status OUTPUT_VARIABLE configure_output
    ERROR_VARIABLE configure_error
  )
  if(NOT configure_status EQUAL 0)
    message(FATAL_ERROR "package configure failed: ${configure_output}${configure_error}")
  endif()
  execute_process(
    COMMAND "${HFS_CMAKE_COMMAND}" -E env LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=0
            "${HFS_CMAKE_COMMAND}" --build "${tree}" --target package
    RESULT_VARIABLE package_status OUTPUT_VARIABLE package_output
    ERROR_VARIABLE package_error
  )
  if(NOT package_status EQUAL 0)
    message(FATAL_ERROR "package build failed: ${package_output}${package_error}")
  endif()
  file(GLOB packages "${tree}/harnessfs_${version}_*.deb")
  list(LENGTH packages package_count)
  if(NOT package_count EQUAL 1)
    message(FATAL_ERROR "expected one DEB, found ${package_count}: ${packages}")
  endif()
  list(GET packages 0 package)
  set(${output} "${package}" PARENT_SCOPE)
endfunction()

build_deb(first 0.1.0 first_deb)
build_deb(second 0.1.0 second_deb)
file(SHA256 "${first_deb}" first_digest)
file(SHA256 "${second_deb}" second_digest)
if(NOT first_digest STREQUAL second_digest)
  message(FATAL_ERROR "clean Community package builds are not reproducible")
endif()

execute_process(
  COMMAND "${OPENSSL_EXECUTABLE}" genpkey -algorithm RSA
          -pkeyopt rsa_keygen_bits:2048 -out "${HFS_TEST_ROOT}/release.key"
  RESULT_VARIABLE key_status OUTPUT_QUIET ERROR_QUIET
)
if(NOT key_status EQUAL 0)
  message(FATAL_ERROR "unable to create isolated release test key")
endif()
foreach(signature first.sig second.sig)
  execute_process(
    COMMAND "${HFS_CMAKE_COMMAND}" "-DINPUT=${first_deb}"
            "-DPRIVATE_KEY=${HFS_TEST_ROOT}/release.key"
            "-DSIGNATURE=${HFS_TEST_ROOT}/${signature}"
            "-DPUBLIC_KEY=${HFS_TEST_ROOT}/release.pub"
            -P "${HFS_PACKAGING}/sign.cmake"
    RESULT_VARIABLE sign_status OUTPUT_VARIABLE sign_output ERROR_VARIABLE sign_error
  )
  if(NOT sign_status EQUAL 0)
    message(FATAL_ERROR "signing failed: ${sign_output}${sign_error}")
  endif()
endforeach()
file(SHA256 "${HFS_TEST_ROOT}/first.sig" first_signature)
file(SHA256 "${HFS_TEST_ROOT}/second.sig" second_signature)
if(NOT first_signature STREQUAL second_signature)
  message(FATAL_ERROR "signatures over identical packages are not reproducible")
endif()
execute_process(
  COMMAND "${HFS_CMAKE_COMMAND}" "-DINPUT=${first_deb}"
          "-DSIGNATURE=${HFS_TEST_ROOT}/first.sig"
          "-DPUBLIC_KEY=${HFS_TEST_ROOT}/release.pub"
          -P "${HFS_PACKAGING}/verify.cmake"
  RESULT_VARIABLE verify_status
)
if(NOT verify_status EQUAL 0)
  message(FATAL_ERROR "offline package signature verification failed")
endif()
file(COPY_FILE "${first_deb}" "${HFS_TEST_ROOT}/tampered.deb")
file(APPEND "${HFS_TEST_ROOT}/tampered.deb" "tamper")
execute_process(
  COMMAND "${HFS_CMAKE_COMMAND}" "-DINPUT=${HFS_TEST_ROOT}/tampered.deb"
          "-DSIGNATURE=${HFS_TEST_ROOT}/first.sig"
          "-DPUBLIC_KEY=${HFS_TEST_ROOT}/release.pub"
          -P "${HFS_PACKAGING}/verify.cmake"
  RESULT_VARIABLE tampered_status OUTPUT_QUIET ERROR_QUIET
)
if(tampered_status EQUAL 0)
  message(FATAL_ERROR "tampered package signature was accepted")
endif()

execute_process(COMMAND "${DPKG_DEB_EXECUTABLE}" -c "${first_deb}"
                RESULT_VARIABLE list_status OUTPUT_VARIABLE inventory)
if(NOT list_status EQUAL 0)
  message(FATAL_ERROR "dpkg-deb rejected the package")
endif()
set(executables)
string(REPLACE "\n" ";" inventory_lines "${inventory}")
foreach(line IN LISTS inventory_lines)
  if(line MATCHES "^-[^ ]+ .*\\./")
    string(SUBSTRING "${line}" 0 10 mode)
    if(mode MATCHES "[xstST]")
      list(APPEND executables "${line}")
    endif()
  endif()
endforeach()
list(LENGTH executables executable_count)
if(NOT executable_count EQUAL 2 OR
   NOT inventory MATCHES "\\./usr/bin/hfs([^d]|$)" OR
   NOT inventory MATCHES "\\./usr/bin/hfsd" OR
   NOT inventory MATCHES "\\./usr/lib/systemd/system/harnessfs\\.service" OR
   NOT inventory MATCHES "\\./usr/lib/systemd/system/harnessfs-mount@\\.service" OR
   NOT inventory MATCHES "\\./usr/lib/udev/rules\\.d/99-harnessfs-disks\\.rules" OR
   NOT inventory MATCHES "\\./usr/share/doc/harnessfs/sbom\\.spdx\\.json" OR
   NOT inventory MATCHES "\\./usr/share/doc/harnessfs/sbom\\.cdx\\.json")
  message(FATAL_ERROR "package payload mismatch:\n${inventory}")
endif()
string(TOLOWER "${inventory}" lower_inventory)
foreach(forbidden "hfs.ko" "sidecar" "/hfs-mount" "/hfs-supervisor" "/hfs-web")
  if(lower_inventory MATCHES "${forbidden}")
    message(FATAL_ERROR "forbidden product artifact shipped: ${forbidden}")
  endif()
endforeach()

set(extracted "${HFS_TEST_ROOT}/extracted")
execute_process(COMMAND "${DPKG_DEB_EXECUTABLE}" -x "${first_deb}" "${extracted}" RESULT_VARIABLE ext_rc)
execute_process(COMMAND "${DPKG_DEB_EXECUTABLE}" -e "${first_deb}" "${extracted}/DEBIAN" RESULT_VARIABLE ctl_rc)
if(NOT ext_rc EQUAL 0 OR NOT ctl_rc EQUAL 0)
  message(FATAL_ERROR "failed to unpack DEB payload/control")
endif()
file(READ "${extracted}/DEBIAN/control" control_text)
if(NOT control_text MATCHES "Depends: libc6, libstdc\\+\\+6, fuse3, libssl3t64 \\| libssl3, libisal2, liburing2" OR
   NOT EXISTS "${extracted}/DEBIAN/postinst" OR
   NOT EXISTS "${extracted}/DEBIAN/prerm" OR
   NOT EXISTS "${extracted}/DEBIAN/postrm")
  message(FATAL_ERROR "DEBIAN control/maintainer scripts failed SEC-009 contract:\n${control_text}")
endif()
execute_process(
  COMMAND "${Python3_EXECUTABLE}" "${HFS_PACKAGING}/../sbom/generate_sbom.py"
          --verify-only
          --hfs-binary "${extracted}/usr/bin/hfs"
          --hfsd-binary "${extracted}/usr/bin/hfsd"
          --packaging-dir "${HFS_PACKAGING}"
          --spdx-out "${extracted}/usr/share/doc/harnessfs/sbom.spdx.json"
          --cdx-out "${extracted}/usr/share/doc/harnessfs/sbom.cdx.json"
  RESULT_VARIABLE sbom_verify_rc ERROR_VARIABLE sbom_verify_err
)
if(NOT sbom_verify_rc EQUAL 0)
  message(FATAL_ERROR "embedded DEB binary SBOM verification failed: ${sbom_verify_err}")
endif()

build_deb(upgrade 0.2.0 upgrade_deb)
set(root "${HFS_TEST_ROOT}/root")
file(MAKE_DIRECTORY "${root}/var/lib/dpkg/updates" "${root}/var/lib/dpkg/info")
file(WRITE "${root}/var/lib/dpkg/status" "")
set(package_path "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
foreach(operation
    "${first_deb}|0.1.0|none"
    "${upgrade_deb}|0.2.0|none"
    "${first_deb}|0.1.0|--force-downgrade")
  string(REPLACE "|" ";" fields "${operation}")
  list(GET fields 0 package)
  list(GET fields 1 expected_version)
  list(GET fields 2 downgrade)
  if(downgrade STREQUAL "none")
    set(downgrade)
  endif()
  execute_process(
    COMMAND "${HFS_CMAKE_COMMAND}" -E env "PATH=${package_path}" "DPKG_ROOT=${root}"
            "${DPKG_EXECUTABLE}" "--root=${root}"
            "--admindir=${root}/var/lib/dpkg" --force-not-root
            --force-script-chrootless --force-depends ${downgrade}
            --install "${package}"
    RESULT_VARIABLE install_status OUTPUT_QUIET ERROR_QUIET
  )
  execute_process(
    COMMAND "${DPKG_QUERY_EXECUTABLE}" "--admindir=${root}/var/lib/dpkg"
            -W "-f=\${Status} \${Version}" harnessfs
    RESULT_VARIABLE query_status OUTPUT_VARIABLE package_status
  )
  if(NOT install_status EQUAL 0 OR NOT query_status EQUAL 0 OR
     NOT package_status STREQUAL "install ok installed ${expected_version}" OR
     NOT EXISTS "${root}/usr/bin/hfs" OR NOT EXISTS "${root}/usr/bin/hfsd")
    message(FATAL_ERROR
      "install/upgrade/rollback failed for ${package}: ${package_status}")
  endif()
endforeach()
