cmake_minimum_required(VERSION 3.20)
project(agentum_cpp_sdk VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ── Dependencies ──────────────────────────────────────────────────────────────

include(FetchContent)

# nlohmann/json — single header download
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
    URL https://github.com/google/googletest/archive/v1.14.0.zip
)
set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(googletest)

# libcurl
find_package(CURL REQUIRED)

# ── Library ───────────────────────────────────────────────────────────────────

add_library(agentum_sdk src/client.cpp)
target_include_directories(agentum_sdk
    PUBLIC  include
    PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/include
)
target_link_libraries(agentum_sdk PUBLIC CURL::libcurl)

# ── Tests ─────────────────────────────────────────────────────────────────────

enable_testing()

add_executable(agentum_tests test/client_test.cpp)
target_include_directories(agentum_tests PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/include)
target_link_libraries(agentum_tests PRIVATE agentum_sdk GTest::gtest_main)

include(GoogleTest)
gtest_discover_tests(agentum_tests)
