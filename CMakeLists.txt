cmake_minimum_required(VERSION 3.20)

project(HarnessFS VERSION 0.1.0 LANGUAGES NONE)

get_filename_component(HFS_REPOSITORY_ROOT "${CMAKE_CURRENT_SOURCE_DIR}" ABSOLUTE)
set(HFS_REPOSITORY_ROOT "${HFS_REPOSITORY_ROOT}" CACHE INTERNAL
    "HarnessFS repository root")
set(HFS_BUILD_TOOLS_DIR "${HFS_REPOSITORY_ROOT}/tools/build")

include("${HFS_BUILD_TOOLS_DIR}/cmake/HfsBuildEntry.cmake")
