cmake_minimum_required(VERSION 3.20)
project(trojan LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_BUILD_TYPE Release)

if(WIN32)
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -mwindows")
endif()

add_compile_options(-O2 -ffunction-sections -fdata-sections -fno-rtti -fno-exceptions)
set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -Wl,--gc-sections -Wl,--strip-all")

find_package(CURL REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(SQLite3 REQUIRED)

file(GLOB_RECURSE SOURCES "src/*.cpp")
add_executable(trojan ${SOURCES})

target_include_directories(trojan PRIVATE
    src/
    ${CURL_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIR}
    ${SQLite3_INCLUDE_DIRS}
)

target_link_libraries(trojan PRIVATE
    ${CURL_LIBRARIES}
    ${OPENSSL_LIBRARIES}
    ${SQLite3_LIBRARIES}
    ws2_32 crypt32 wininet gdi32 user32
    advapi32 shell32 ole32 oleaut32
    uuid ntdll wbemuuid iphlpapi
enable_language(ASM_MASM)

target_sources(trojan PRIVATE
    # ... tes autres sources ...
    src/util/syscall_stub.asm
)