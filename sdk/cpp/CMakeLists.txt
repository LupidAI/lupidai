cmake_minimum_required(VERSION 3.20)
project(AgentumSDK VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ── Dependencies ─────────────────────────────────────────────────────────────

include(FetchContent)

# nlohmann/json (header-only)
FetchContent_Declare(
    nlohmann_json
    URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.hpp
    DOWNLOAD_NO_EXTRACT TRUE
    DOWNLOAD_DIR ${CMAKE_CURRENT_BINARY_DIR}/include/nlohmann
)
FetchContent_MakeAvailable(nlohmann_json)

# GoogleTest
FetchContent_Declare(
    googletest
    URL https://github.com/google/googletest/archive/refs/tags/v1.14.0.tar.gz
)
set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(googletest)

# libcurl — prefer Homebrew on macOS (avoids Xcode SDK .tbd stubs)
if(APPLE AND EXISTS "/opt/homebrew/opt/curl")
    set(CURL_ROOT "/opt/homebrew/opt/curl")
    set(CURL_INCLUDE_DIR "${CURL_ROOT}/include")
    set(CURL_LIBRARY "${CURL_ROOT}/lib/libcurl.dylib")
endif()
find_package(CURL REQUIRED)

# ── Library target ────────────────────────────────────────────────────────────

add_library(agentum_sdk STATIC
    src/client.cpp
)

target_include_directories(agentum_sdk PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_BINARY_DIR}/include
)

target_link_libraries(agentum_sdk PUBLIC CURL::libcurl)

# ── Tests ─────────────────────────────────────────────────────────────────────

enable_testing()

add_executable(agentum_sdk_tests
    test/client_test.cpp
)

target_include_directories(agentum_sdk_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_BINARY_DIR}/include
)

target_link_libraries(agentum_sdk_tests PRIVATE
    agentum_sdk
    GTest::gtest_main
    CURL::libcurl
)

include(GoogleTest)
gtest_discover_tests(agentum_sdk_tests)
