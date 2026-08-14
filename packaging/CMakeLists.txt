cmake_minimum_required(VERSION 3.20)
project(HarnessFSCommunityPackage VERSION 0.1.0 LANGUAGES NONE)

# The package layout is absolute and intentionally independent of a developer's
# normal /usr/local install prefix.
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

install(PROGRAMS "${HFS_CLI}" "${HFS_DAEMON}" DESTINATION usr/bin)
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/debian/harnessfs.service"
        DESTINATION lib/systemd/system)
install(FILES
        "${CMAKE_CURRENT_SOURCE_DIR}/community-package-inventory.v1.json"
        "${CMAKE_CURRENT_SOURCE_DIR}/sbom.spdx.json"
        DESTINATION usr/share/doc/harnessfs)

set(CPACK_GENERATOR DEB)
set(CPACK_PACKAGE_NAME harnessfs)
set(CPACK_PACKAGE_VENDOR HarnessFS)
set(CPACK_PACKAGE_CONTACT "HarnessFS Community <community@harnessfs.invalid>")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY
    "HarnessFS Community distributed filesystem")
set(CPACK_DEBIAN_PACKAGE_SECTION admin)
set(CPACK_DEBIAN_PACKAGE_PRIORITY optional)
set(CPACK_DEBIAN_PACKAGE_DEPENDS
    "libc6, libstdc++6, libssl3t64 | libssl3, openssl")
set(CPACK_DEBIAN_PACKAGE_HOMEPAGE "https://harnessfs.invalid/community")
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
set(CPACK_DEBIAN_PACKAGE_CONTROL_STRICT_PERMISSION TRUE)
set(CPACK_PACKAGE_CHECKSUM SHA256)
set(CPACK_SET_DESTDIR TRUE)
set(CPACK_PACKAGING_INSTALL_PREFIX "/")
include(CPack)
