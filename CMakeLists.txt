cmake_minimum_required(VERSION 3.20)

project(NetworkAnalyzer LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(libpcap REQUIRED)

add_executable(NetworkAnalyzer
    src/main.cpp
)

target_link_libraries(NetworkAnalyzer
    PRIVATE libpcap::libpcap
)
