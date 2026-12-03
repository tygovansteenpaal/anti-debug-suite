cmake_minimum_required(VERSION 3.20)
project(AntiDebugSuite CXX)
set(CMAKE_CXX_STANDARD 17)

set(SOURCES
    src/anti_debug.cpp
    src/anti_vm.cpp
    src/anti_sandbox.cpp
    src/antidbg_impl.cpp
)

# Static library
add_library(antidbg STATIC ${SOURCES})
target_include_directories(antidbg PUBLIC include)
target_compile_definitions(antidbg PRIVATE UNICODE _UNICODE)
target_link_libraries(antidbg PRIVATE psapi iphlpapi shell32)
target_compile_options(antidbg PRIVATE /W4 /EHsc)

# Demo executable
add_executable(antidbg_demo src/main.cpp)
target_link_libraries(antidbg_demo PRIVATE antidbg psapi iphlpapi shell32)
target_compile_definitions(antidbg_demo PRIVATE UNICODE _UNICODE)

# To integrate in your project:
#   target_link_libraries(your_exe PRIVATE antidbg psapi iphlpapi shell32)
