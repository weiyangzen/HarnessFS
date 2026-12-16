cmake_minimum_required(VERSION 3.20)

project(HarnessFS VERSION 0.1.0 LANGUAGES NONE)

get_filename_component(HFS_REPOSITORY_ROOT "${CMAKE_CURRENT_SOURCE_DIR}" ABSOLUTE)
set(HFS_REPOSITORY_ROOT "${HFS_REPOSITORY_ROOT}" CACHE INTERNAL
    "HarnessFS repository root")
set(HFS_BUILD_TOOLS_DIR "${HFS_REPOSITORY_ROOT}/tools/build")
set(HFS_WAVE6_TOOLS_DIR "${HFS_BUILD_TOOLS_DIR}/w6" CACHE INTERNAL
    "HarnessFS Wave-6 build policy and verification helpers")
set(HFS_WAVE6_PROFILE_SCHEMA "harnessfs.w6.qualification_profiles.v1" CACHE INTERNAL
    "Frozen Wave-6 M-055 qualification profile schema")
set(HFS_WAVE6_QUALIFICATION_MANIFEST
    "${HFS_REPOSITORY_ROOT}/compatibility/w6/qualification_profiles.json"
    CACHE INTERNAL "Frozen Wave-6 M-055 signed qualification manifest")

include("${HFS_BUILD_TOOLS_DIR}/cmake/HfsBuildEntry.cmake")
include("${HFS_WAVE6_TOOLS_DIR}/w6_build_policy.cmake")
