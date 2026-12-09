cmake_minimum_required(VERSION 3.18)
project(keybox_native LANGUAGES C)

include(CTest)
set(KEYBOX_BUILD_TESTS "${BUILD_TESTING}")
add_subdirectory(native/common)
