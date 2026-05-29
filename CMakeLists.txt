cmake_minimum_required(VERSION 3.14)

project(UAVTrustLink VERSION 1.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(UAVTRUSTLINK_TINY_PKI_PATH "" CACHE PATH
    "Use a local TinyPKI checkout instead of fetching the release tag")

if (UAVTRUSTLINK_TINY_PKI_PATH)
    add_subdirectory("${UAVTRUSTLINK_TINY_PKI_PATH}" tinypki-local)
else ()
    include(FetchContent)
    FetchContent_Declare(
        TinyPKI
        GIT_REPOSITORY https://github.com/kakahuote1/TinyPKI.git
        GIT_TAG v1.0.0
    )
    FetchContent_MakeAvailable(TinyPKI)
endif ()

add_executable(uav_trustlink src/main.c)
target_link_libraries(uav_trustlink PRIVATE tinypki)

if (MSVC)
    target_compile_options(uav_trustlink PRIVATE /W4)
else ()
    target_compile_options(uav_trustlink PRIVATE -Wall -Wextra)
endif ()

install(TARGETS uav_trustlink RUNTIME DESTINATION bin)
install(DIRECTORY config/ DESTINATION etc/uavtrustlink)
