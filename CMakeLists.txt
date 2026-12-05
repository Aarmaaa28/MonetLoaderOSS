cmake_minimum_required(VERSION 3.21.0)
set(CMAKE_EXPORT_COMPILE_COMMANDS)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_SCAN_FOR_MODULES 0)

# ------ Project ------
project(DialogGuard VERSION 1.0.0)

# Preserve size flags on dependencies; scope stricter project warnings to DialogGuard.
add_compile_options(
    -ffunction-sections
    -fdata-sections
    -ffile-prefix-map=${CMAKE_SOURCE_DIR}=.
    -g0
)

# LibreSSL (static crypto for SHA-256 whitelist/scanning)
set(LIBRESSL_APPS OFF)
set(LIBRESSL_TESTS OFF)
add_subdirectory(lib/libressl)

# ------ Standalone Universal DialogGuard (libDialogGuard.so) ------
add_library(DialogGuard SHARED
    cpp/security/standalone/DialogGuardCore.cpp
    cpp/security/standalone/DialogGuardHooks.cpp
    cpp/security/standalone/DialogGuardMain.cpp
    cpp/hook/backend32/inlineHook.c
    cpp/hook/backend32/relocate.c
    cpp/hook/backend64/And64InlineHook.cpp
    cpp/hook/monethook.cpp
    lib/raknet/BitStream.cpp
    lib/raknet/DS_HuffmanEncodingTree.cpp
    lib/raknet/StringCompressor.cpp
)

target_compile_options(DialogGuard PRIVATE
    -Wall
    -Wshadow
    -Wno-format-security
    "$<$<COMPILE_LANGUAGE:CXX>:-fno-rtti>"
    "$<$<COMPILE_LANGUAGE:CXX>:-fexceptions>"
    "$<$<AND:$<COMPILE_LANGUAGE:CXX>,$<CXX_COMPILER_ID:Clang>>:-Wno-unused-private-field>"
)

if(ANDROID_ABI STREQUAL "armeabi-v7a")
    target_compile_options(DialogGuard PRIVATE -mfloat-abi=softfp)
elseif(ANDROID_ABI STREQUAL "arm64-v8a")
    target_link_options(DialogGuard PRIVATE -Wl,-z,max-page-size=16384)
endif()

if(NOT CMAKE_BUILD_TYPE STREQUAL "Debug" AND NOT CMAKE_BUILD_TYPE STREQUAL "RelWithDebInfo")
    target_compile_options(DialogGuard PRIVATE -fvisibility=hidden
        "$<$<COMPILE_LANGUAGE:CXX>:-fvisibility-inlines-hidden>")
    target_link_options(DialogGuard PRIVATE -Wl,--gc-sections,--strip-all,--exclude-libs,ALL)
else()
    target_link_options(DialogGuard PRIVATE -Wl,--gc-sections)
endif()

target_include_directories(DialogGuard PRIVATE
    ${PROJECT_SOURCE_DIR}/cpp
    ${PROJECT_SOURCE_DIR}/lib
    ${PROJECT_SOURCE_DIR}/lib/lua
)
target_link_libraries(DialogGuard PRIVATE crypto log dl)
target_compile_definitions(DialogGuard PRIVATE
    "DIALOG_GUARD_STANDALONE=1"
    "PROJECT_VERSION=\"${PROJECT_VERSION}\"")
