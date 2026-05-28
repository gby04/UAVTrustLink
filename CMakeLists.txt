cmake_minimum_required(VERSION 3.14)

project(UAVTrustLink VERSION 1.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

include(FetchContent)
FetchContent_Declare(
    TinyPKI
    GIT_REPOSITORY https://github.com/kakahuote1/TinyPKI.git
    GIT_TAG v1.0.0
)
FetchContent_MakeAvailable(TinyPKI)

add_executable(uav_trustlink src/main.c)
target_link_libraries(uav_trustlink PRIVATE tinypki)

if (MSVC)
    target_compile_options(uav_trustlink PRIVATE /W4)
else ()
    target_compile_options(uav_trustlink PRIVATE -Wall -Wextra)
endif ()
