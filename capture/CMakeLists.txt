cmake_minimum_required(VERSION 3.20)

project(NetworkAnalyzer LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(libpcap REQUIRED)

# configure depends means rerun the glob on build
file(GLOB_RECURSE SRC CONFIGURE_DEPENDS src/*.cpp)

add_executable(NetworkAnalyzer ${SRC})

# workspace
target_include_directories(NetworkAnalyzer PRIVATE include/)

target_link_libraries(NetworkAnalyzer
    PRIVATE libpcap::libpcap
)
