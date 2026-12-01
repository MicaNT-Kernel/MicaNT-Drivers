cmake_minimum_required(VERSION 3.25)
project(micant_driver_ndis LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(test_ndis tests/test_ndis.cpp)
target_include_directories(test_ndis PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../../include
)

if(WIN32)
    target_compile_definitions(test_ndis PRIVATE
        _CRT_SECURE_NO_WARNINGS
        _ALLOW_COMPILER_AND_STL_VERSION_MISMATCH
    )
else()
    target_compile_definitions(test_ndis PRIVATE "__int64=long long")
endif()

if(MSVC)
    target_compile_options(test_ndis PRIVATE /W4 /WX /EHsc /utf-8 /wd4201 /wd4100)
elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    target_compile_options(test_ndis PRIVATE
        -Wall -Wextra -Wpedantic -Werror
        -Wno-unused-parameter -Wno-missing-field-initializers
        -Wno-gnu-anonymous-struct -Wno-nested-anon-types
        -Wno-language-extension-token
    )
else()
    target_compile_options(test_ndis PRIVATE
        -Wall -Wextra -Werror
        -Wno-unused-parameter -Wno-missing-field-initializers
        -Wno-class-memaccess -Wno-cast-function-type -Wno-sign-compare
    )
endif()

add_test(NAME DriverTest_ndis COMMAND test_ndis)
