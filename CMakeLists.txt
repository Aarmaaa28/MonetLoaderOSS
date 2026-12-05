cmake_minimum_required(VERSION 3.21.0)
set(CMAKE_EXPORT_COMPILE_COMMANDS)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_SCAN_FOR_MODULES 0)

# ------ Build options ------
add_compile_options(-ffunction-sections -fdata-sections -fno-rtti -fexceptions
    -ffile-prefix-map=${CMAKE_SOURCE_DIR}=.)

if(${ANDROID_ABI} STREQUAL "armeabi-v7a")
    add_compile_options(-mfloat-abi=softfp)
elseif(${ANDROID_ABI} STREQUAL "arm64-v8a")
    add_link_options(-Wl,-z,max-page-size=16384)
endif()

if(NOT CMAKE_BUILD_TYPE STREQUAL "Debug" AND NOT CMAKE_BUILD_TYPE STREQUAL "RelWithDebInfo")
    add_compile_options(-g0 -fvisibility=hidden -fvisibility-inlines-hidden)
    add_link_options(-Wl,--gc-sections,--strip-all,--exclude-libs,ALL)
else()
    add_compile_options(-g0)
    add_link_options(-Wl,--gc-sections)
endif()

# ------ Project ------
project(dialogguard VERSION 2.0.0)

# LibreSSL (static crypto for SHA-256 whitelist/scanning)
set(LIBRESSL_APPS OFF)
set(LIBRESSL_TESTS OFF)
add_subdirectory(lib/libressl)

# ------ Standalone Universal DialogGuard (libdialogguard.so) ------
add_library(dialogguard SHARED
    cpp/security/standalone/dialog_guard_core.cpp
    cpp/security/standalone/dialog_guard_hooks.cpp
    cpp/security/standalone/dialog_guard_main.cpp
    cpp/hook/backend32/inlineHook.c
    cpp/hook/backend32/relocate.c
    cpp/hook/backend64/And64InlineHook.cpp
    cpp/hook/monethook.cpp
    lib/raknet/BitStream.cpp
    lib/raknet/DS_HuffmanEncodingTree.cpp
    lib/raknet/StringCompressor.cpp
)
target_include_directories(dialogguard PRIVATE
    ${PROJECT_SOURCE_DIR}/cpp
)
target_include_directories(dialogguard SYSTEM PRIVATE
    ${PROJECT_SOURCE_DIR}/lib
    ${PROJECT_SOURCE_DIR}/lib/lua
)
target_compile_options(dialogguard PRIVATE
    -Wall -Wextra -Wshadow -Wredundant-decls -Wmissing-declarations
    -Wno-unused-private-field
)
set_source_files_properties(
    lib/raknet/BitStream.cpp
    lib/raknet/DS_HuffmanEncodingTree.cpp
    lib/raknet/StringCompressor.cpp
    PROPERTIES COMPILE_OPTIONS "-w"
)
target_link_libraries(dialogguard PRIVATE crypto log dl)
target_compile_definitions(dialogguard PRIVATE
    "DIALOG_GUARD_STANDALONE=1"
    "PROJECT_VERSION=\"${PROJECT_VERSION}\"")
