# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the MIT License.

cmake_minimum_required(VERSION 3.20)
project(wsl_portable VERSION 2.6.0 LANGUAGES C CXX)

option(WSL_PORTABLE_BUILD_TESTS "Build host/Windows unit tests" ON)

if(MSVC)
    # Static CRT keeps the portable executable independent of redistributable DLLs.
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(wsl_portable_zstd STATIC third_party/zstd/zstddeclib.c)
target_include_directories(wsl_portable_zstd PUBLIC third_party/zstd)
target_compile_definitions(wsl_portable_zstd PRIVATE ZSTD_DISABLE_ASM=1)
if(MSVC)
    target_compile_options(wsl_portable_zstd PRIVATE /W0)
else()
    target_compile_options(wsl_portable_zstd PRIVATE -w)
endif()

# Apply strict warnings to our C++ targets, leaving the vendored C decoder alone.
if(WIN32)
    add_compile_definitions(UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
endif()
if(MSVC)
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS)
    add_compile_options("$<$<COMPILE_LANGUAGE:CXX>:/W4;/WX;/utf-8;/permissive-;/EHsc>")
else()
    add_compile_options("$<$<COMPILE_LANGUAGE:CXX>:-Wall;-Wextra;-Werror>")
endif()

add_library(wsl_portable_core STATIC
    common/Sha256.cpp
    common/Utf8.cpp
    common/PortablePaths.cpp
    common/PortableConfig.cpp
    common/DistroStore.cpp
    payload/PayloadExtractor.cpp
    session/Channel.cpp
    session/LocalhostRelay.cpp
    session/NtInterop.cpp
    session/ConsoleTerminal.cpp
    session/WslGuestSession.cpp
    session/SessionMux.cpp
    cli/CliParser.cpp
    cli/DistroOps.cpp
    vm/HcsSchema.cpp
    vm/Plan9Server.cpp
    vm/QemuPortableVm.cpp
)
target_include_directories(wsl_portable_core PUBLIC . common payload third_party third_party/nlohmann)
target_link_libraries(wsl_portable_core PUBLIC wsl_portable_zstd)

if(WIN32)
    target_link_libraries(wsl_portable_core PUBLIC ws2_32 advapi32 bcrypt iphlpapi)
    add_executable(wsl-portable
        vm/HcsApi.cpp
        vm/HvSocket.cpp
        vm/NatNetworking.cpp
        vm/PortableVm.cpp
        cli/Elevation.cpp
        cli/main.cpp
        resources/wsl-portable.rc
    )
    # rc.exe needs both the manifest directory and the repository root for Images/wsl.ico.
    target_include_directories(wsl-portable PRIVATE resources ../..)
    target_link_libraries(wsl-portable PRIVATE wsl_portable_core ole32 oleaut32 shell32 user32 userenv ntdll uuid)

    if(MSVC)
        # wsl-portable.rc already embeds RT_MANIFEST #1.
        target_link_options(wsl-portable PRIVATE /MANIFEST:NO /SUBSYSTEM:CONSOLE)
    else()
        target_link_options(wsl-portable PRIVATE -static)
    endif()
elseif(UNIX AND NOT APPLE)
    find_package(Threads REQUIRED)
    target_link_libraries(wsl_portable_core PUBLIC Threads::Threads)
endif()

if(WSL_PORTABLE_BUILD_TESTS)
    enable_testing()
    foreach(test IN ITEMS
        test_protocol_layout
        test_core
        test_cli_protocol
        test_vm_schema
        test_plan9
        test_qemu_bridge
        test_qemu_e2e
    )
        add_executable(${test} tests/${test}.cpp)
        if(test STREQUAL "test_protocol_layout")
            target_include_directories(${test} PRIVATE common)
        else()
            target_link_libraries(${test} PRIVATE wsl_portable_core)
        endif()
        add_test(NAME ${test} COMMAND ${test})
    endforeach()

    set(WSL_PORTABLE_ASSETS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../build/portable/assets" CACHE PATH
        "Runtime assets for the live QEMU test")
    target_compile_definitions(test_cli_protocol PRIVATE WSL_PORTABLE_REPO_ROOT="${CMAKE_CURRENT_SOURCE_DIR}/../..")
    target_compile_definitions(test_qemu_e2e PRIVATE WSL_PORTABLE_ASSETS_DIR="${WSL_PORTABLE_ASSETS_DIR}")
    set_tests_properties(test_qemu_e2e PROPERTIES SKIP_REGULAR_EXPRESSION "\\[SKIP\\] test_qemu_e2e:")
endif()
