cmake_minimum_required(VERSION 3.20)

project(HfsCodecProfileFixture LANGUAGES NONE)

if(NOT DEFINED HFS_SOURCE_ROOT OR HFS_SOURCE_ROOT STREQUAL "")
  message(FATAL_ERROR "HFS_SOURCE_ROOT is required")
endif()
if(NOT DEFINED HFS_FIXTURE_ENABLE_CPP)
  message(FATAL_ERROR "HFS_FIXTURE_ENABLE_CPP is required")
endif()

file(REAL_PATH "${HFS_SOURCE_ROOT}" HFS_REPOSITORY_ROOT)
set(HFS_ENABLE_CPP "${HFS_FIXTURE_ENABLE_CPP}")
set(HFS_ENABLE_RUST OFF)
set(HFS_BUILD_TESTING ON)

if(HFS_ENABLE_CPP)
  enable_language(CXX)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS OFF)
endif()
enable_testing()

include("${HFS_REPOSITORY_ROOT}/tools/build/cmake/HfsModule.cmake")
hfs_initialize_module_targets()

if(HFS_ENABLE_CPP)
  include("${HFS_REPOSITORY_ROOT}/tools/build/cmake/HfsDependencies.cmake")
  hfs_load_dependency_lock("${HFS_REPOSITORY_ROOT}/tools/build/dependencies.v1.json")
  foreach(_hfs_dep_dir platform/crypto platform/wal platform/cluster platform/ports)
    set(HFS_ACTIVE_MODULE_DIRECTORY "${HFS_REPOSITORY_ROOT}/src/${_hfs_dep_dir}")
    include("${HFS_ACTIVE_MODULE_DIRECTORY}/hfs-module.cmake")
  endforeach()
endif()

get_property(targets_before DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
set(HFS_ACTIVE_MODULE_DIRECTORY "${HFS_REPOSITORY_ROOT}/src/codec")
include("${HFS_ACTIVE_MODULE_DIRECTORY}/hfs-module.cmake")
get_property(targets_after DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)

if(NOT HFS_ENABLE_CPP)
  if(TARGET hfs_codec)
    message(FATAL_ERROR "codec manifest created a target with C++ disabled")
  endif()
  if(NOT "${targets_after}" STREQUAL "${targets_before}")
    message(FATAL_ERROR
      "codec manifest changed the target set with C++ disabled: "
      "before='${targets_before}', after='${targets_after}'")
  endif()
  get_property(registered_targets GLOBAL PROPERTY HFS_CPP_MODULE_TARGETS)
  if(registered_targets)
    message(FATAL_ERROR
      "codec manifest registered C++ targets with C++ disabled: ${registered_targets}")
  endif()
  return()
endif()

hfs_finalize_modules()

function(assert_target_property target property expected)
  get_target_property(actual "${target}" "${property}")
  if(NOT "${actual}" STREQUAL "${expected}")
    message(FATAL_ERROR
      "${target} ${property}: expected '${expected}', got '${actual}'")
  endif()
endfunction()

if(NOT TARGET hfs_codec)
  message(FATAL_ERROR "codec manifest omitted its C++-enabled target")
endif()

assert_target_property(hfs_codec TYPE STATIC_LIBRARY)
assert_target_property(
  hfs_codec SOURCES
  "${HFS_REPOSITORY_ROOT}/src/codec/codec.cc;${HFS_REPOSITORY_ROOT}/src/codec/erasure_codec_port.cc;${HFS_REPOSITORY_ROOT}/src/codec/isa_l.cc;${HFS_REPOSITORY_ROOT}/src/codec/portable.cc")
assert_target_property(
  hfs_codec INCLUDE_DIRECTORIES "${HFS_REPOSITORY_ROOT}/include")
assert_target_property(hfs_codec HFS_MODULE_DEPENDENCIES platform_ports)
set(_expected_links)
if(TARGET ISAL::isal)
  list(APPEND _expected_links ISAL::isal)
endif()
if(CMAKE_DL_LIBS)
  list(APPEND _expected_links ${CMAKE_DL_LIBS})
endif()
list(APPEND _expected_links hfs_platform_ports)
string(JOIN ";" _expected_links_str ${_expected_links})
assert_target_property(hfs_codec LINK_LIBRARIES "${_expected_links_str}")
assert_target_property(hfs_codec COMPILE_FEATURES cxx_std_20)

get_property(registered_targets GLOBAL PROPERTY HFS_CPP_MODULE_TARGETS)
if(NOT "${registered_targets}" STREQUAL
   "hfs_crypto;hfs_wal;hfs_cluster;hfs_platform_ports;hfs_codec")
  message(FATAL_ERROR
    "codec manifest registration changed: ${registered_targets}")
endif()

get_target_property(build_dependencies hfs_cpp_build MANUALLY_ADDED_DEPENDENCIES)
if(NOT "${build_dependencies}" STREQUAL
   "hfs_crypto;hfs_wal;hfs_cluster;hfs_platform_ports;hfs_codec")
  message(FATAL_ERROR
    "codec build aggregation changed: ${build_dependencies}")
endif()
