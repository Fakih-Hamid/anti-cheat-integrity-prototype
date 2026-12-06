cmake_minimum_required(VERSION 3.20)
project(game_security_tool LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_MSVC_DEBUG_INFORMATION_FORMAT "$<$<CONFIG:Debug>:ProgramDatabase>")

add_compile_definitions(UNICODE _UNICODE NOMINMAX)

set(SRC_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/src")

set(CORE_SOURCES
    ${SRC_ROOT}/core/scanner.cpp
    ${SRC_ROOT}/core/monitor.cpp
    ${SRC_ROOT}/core/detector.cpp
    ${SRC_ROOT}/memory/pattern_scanner.cpp
    ${SRC_ROOT}/memory/memory_protection.cpp
    ${SRC_ROOT}/memory/signature_database.cpp
    ${SRC_ROOT}/processes/process_manager.cpp
    ${SRC_ROOT}/processes/module_scanner.cpp
    ${SRC_ROOT}/processes/integrity_checker.cpp
    ${SRC_ROOT}/ui/console_interface.cpp
)

set(WINDOWS_LIBS
    Psapi
    Wintrust
    Crypt32
)

add_library(game_security_tool_lib STATIC ${CORE_SOURCES})
target_include_directories(game_security_tool_lib PUBLIC ${SRC_ROOT})
target_compile_options(game_security_tool_lib PRIVATE /FS)
target_link_libraries(game_security_tool_lib PUBLIC ${WINDOWS_LIBS})

add_executable(game_security_tool ${SRC_ROOT}/main.cpp)
target_link_libraries(game_security_tool PRIVATE game_security_tool_lib)

include(FetchContent)
set(FETCHCONTENT_UPDATES_DISCONNECTED ON)

FetchContent_Declare(
    googletest
    URL https://github.com/google/googletest/archive/refs/tags/v1.14.0.zip
)

set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
set(BUILD_GMOCK OFF CACHE BOOL "" FORCE)
set(BUILD_GTEST ON CACHE BOOL "" FORCE)

FetchContent_MakeAvailable(googletest)

enable_testing()

set(TEST_SOURCES
    tests/test_scanner.cpp
    tests/test_monitor.cpp
    tests/test_integrity.cpp
)

add_executable(game_security_tool_tests ${TEST_SOURCES})
target_compile_options(game_security_tool_tests PRIVATE /FS)
target_include_directories(game_security_tool_tests PRIVATE ${SRC_ROOT})
target_link_libraries(game_security_tool_tests PRIVATE
    GTest::gtest_main
    game_security_tool_lib
    ${WINDOWS_LIBS}
)

include(GoogleTest)
gtest_discover_tests(game_security_tool_tests)


