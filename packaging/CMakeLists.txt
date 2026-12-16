cmake_minimum_required(VERSION 3.20)
project(HarnessFSCommunityPackage VERSION 0.1.0 LANGUAGES NONE)

set(CMAKE_INSTALL_PREFIX "/" CACHE PATH "HarnessFS package root" FORCE)

if(DEFINED HFS_PACKAGE_VERSION)
  if(NOT HFS_PACKAGE_VERSION MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+([~+-][0-9A-Za-z.]+)?$")
    message(FATAL_ERROR "HFS_PACKAGE_VERSION is not a bounded Debian version")
  endif()
  set(CPACK_PACKAGE_VERSION "${HFS_PACKAGE_VERSION}")
else()
  set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
endif()

foreach(input HFS_CLI HFS_DAEMON)
  if(NOT DEFINED ${input} OR NOT IS_ABSOLUTE "${${input}}" OR
     NOT EXISTS "${${input}}")
    message(FATAL_ERROR "${input} must name an existing absolute product binary")
  endif()
endforeach()
get_filename_component(cli_name "${HFS_CLI}" NAME)
get_filename_component(daemon_name "${HFS_DAEMON}" NAME)
if(NOT cli_name STREQUAL "hfs" OR NOT daemon_name STREQUAL "hfsd")
  message(FATAL_ERROR "Community package accepts exactly hfs and hfsd")
endif()

find_package(Python3 COMPONENTS Interpreter REQUIRED)
set(HFS_SBOM_SCRIPT "${CMAKE_CURRENT_SOURCE_DIR}/../sbom/generate_sbom.py")
set(HFS_SBOM_COMPONENTS "${CMAKE_CURRENT_SOURCE_DIR}/../sbom/community-components.v1.json")
set(HFS_SBOM_OUT_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated-sbom")
set(HFS_GENERATED_SPDX "${HFS_SBOM_OUT_DIR}/sbom.spdx.json")
set(HFS_GENERATED_CDX "${HFS_SBOM_OUT_DIR}/sbom.cdx.json")
file(MAKE_DIRECTORY "${HFS_SBOM_OUT_DIR}")

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=0
          "${Python3_EXECUTABLE}" "${HFS_SBOM_SCRIPT}"
          --hfs-binary "${HFS_CLI}"
          --hfsd-binary "${HFS_DAEMON}"
          --packaging-dir "${CMAKE_CURRENT_SOURCE_DIR}"
          --components "${HFS_SBOM_COMPONENTS}"
          --package-version "${CPACK_PACKAGE_VERSION}"
          --spdx-out "${HFS_GENERATED_SPDX}"
          --cdx-out "${HFS_GENERATED_CDX}"
          --verify
  RESULT_VARIABLE sbom_status
  OUTPUT_VARIABLE sbom_output
  ERROR_VARIABLE sbom_error
)
if(NOT sbom_status EQUAL 0)
  message(FATAL_ERROR "Deterministic binary SBOM generation/verification failed: ${sbom_output}${sbom_error}")
endif()

install(PROGRAMS "${HFS_CLI}" "${HFS_DAEMON}" DESTINATION usr/bin)
install(FILES
        "${CMAKE_CURRENT_SOURCE_DIR}/debian/harnessfs.service"
        "${CMAKE_CURRENT_SOURCE_DIR}/debian/harnessfs-mount@.service"
        DESTINATION usr/lib/systemd/system)
install(FILES
        "${CMAKE_CURRENT_SOURCE_DIR}/udev/99-harnessfs-disks.rules"
        DESTINATION usr/lib/udev/rules.d)
install(FILES
        "${CMAKE_CURRENT_SOURCE_DIR}/community-package-inventory.v1.json"
        "${HFS_GENERATED_SPDX}"
        "${HFS_GENERATED_CDX}"
        DESTINATION usr/share/doc/harnessfs)

set(CPACK_GENERATOR DEB)
set(CPACK_PACKAGE_NAME harnessfs)
set(CPACK_PACKAGE_VENDOR HarnessFS)
set(CPACK_PACKAGE_CONTACT "HarnessFS Security <security@harnessfs.org>")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY
    "HarnessFS Community distributed filesystem")
set(CPACK_DEBIAN_PACKAGE_SECTION admin)
set(CPACK_DEBIAN_PACKAGE_PRIORITY optional)
set(CPACK_DEBIAN_PACKAGE_DEPENDS
    "libc6, libstdc++6, fuse3, libssl3t64 | libssl3, libisal2, liburing2")
set(CPACK_DEBIAN_PACKAGE_HOMEPAGE "https://github.com/weiyangzen/HarnessFS")
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
set(CPACK_DEBIAN_PACKAGE_CONTROL_STRICT_PERMISSION TRUE)
set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
    "${CMAKE_CURRENT_SOURCE_DIR}/debian/postinst;${CMAKE_CURRENT_SOURCE_DIR}/debian/prerm;${CMAKE_CURRENT_SOURCE_DIR}/debian/postrm")
set(CPACK_PACKAGE_CHECKSUM SHA256)
set(CPACK_SET_DESTDIR TRUE)
set(CPACK_PACKAGING_INSTALL_PREFIX "/")
include(CPack)
