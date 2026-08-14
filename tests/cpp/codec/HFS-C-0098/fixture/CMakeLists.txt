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
  "${HFS_REPOSITORY_ROOT}/src/codec/codec.cc;${HFS_REPOSITORY_ROOT}/src/codec/isa_l.cc;${HFS_REPOSITORY_ROOT}/src/codec/portable.cc")
assert_target_property(
  hfs_codec INCLUDE_DIRECTORIES "${HFS_REPOSITORY_ROOT}/include")
assert_target_property(hfs_codec LINK_LIBRARIES "${CMAKE_DL_LIBS}")
assert_target_property(hfs_codec COMPILE_FEATURES cxx_std_20)

get_property(registered_targets GLOBAL PROPERTY HFS_CPP_MODULE_TARGETS)
if(NOT "${registered_targets}" STREQUAL "hfs_codec")
  message(FATAL_ERROR
    "codec manifest registration changed: ${registered_targets}")
endif()

get_target_property(build_dependencies hfs_cpp_build MANUALLY_ADDED_DEPENDENCIES)
if(NOT "${build_dependencies}" STREQUAL "hfs_codec")
  message(FATAL_ERROR
    "codec build aggregation changed: ${build_dependencies}")
endif()
