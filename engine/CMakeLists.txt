cmake_minimum_required(VERSION 3.16)
project(tlsgen_engine LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(OpenSSL 3.0 REQUIRED)
find_package(Threads REQUIRED)

add_compile_options(
    -O3
    -Wall
    -Wextra
    -Werror=return-type
)

include_directories(${CMAKE_CURRENT_SOURCE_DIR}/src)

set(ENGINE_CORE_SOURCES
    src/tls/capabilities.cpp
    src/tls/pki.cpp
    src/tls/ssl_ctx_builder.cpp
    src/dataplane/server_worker.cpp
    src/dataplane/client_worker.cpp
)

add_executable(tlsgen-engine
    src/main.cpp
    ${ENGINE_CORE_SOURCES}
)

target_link_libraries(tlsgen-engine PRIVATE
    OpenSSL::SSL
    OpenSSL::Crypto
    Threads::Threads
    -static-libstdc++
    -static-libgcc
)

add_executable(test_engine_unit
    tests/test_engine_unit.cpp
    ${ENGINE_CORE_SOURCES}
)

target_link_libraries(test_engine_unit PRIVATE
    OpenSSL::SSL
    OpenSSL::Crypto
    Threads::Threads
    -static-libstdc++
    -static-libgcc
)

enable_testing()
add_test(NAME test_engine_unit COMMAND test_engine_unit)
