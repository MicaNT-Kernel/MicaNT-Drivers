cmake_minimum_required(VERSION 3.25)
project(MicaNT-Drivers VERSION 10.0.26100.21 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(MICANT_BUILD_PE_SYS "Build freestanding PE32+ .sys sample drivers when Clang + LLD are available" ON)

if(WIN32)
    add_compile_definitions(
        _CRT_SECURE_NO_WARNINGS
        _ALLOW_COMPILER_AND_STL_VERSION_MISMATCH
    )
else()
    # Map MSVC __int64 token used in canonical NT executive headers cleanly on LP64 POSIX toolchains
    add_compile_definitions("__int64=long long")
endif()

# Shared strict zero-warning compiler options matching MicaNT canonical policy
function(micant_apply_strict_warnings target_name)
    if(MSVC)
        target_compile_options(${target_name} PRIVATE /W4 /WX /EHsc /utf-8 /wd4201 /wd4100)
    elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        target_compile_options(${target_name} PRIVATE
            -Wall -Wextra -Wpedantic -Werror
            -Wno-unused-parameter -Wno-missing-field-initializers
            -Wno-gnu-anonymous-struct -Wno-nested-anon-types
            -Wno-language-extension-token
        )
    else()
        target_compile_options(${target_name} PRIVATE
            -Wall -Wextra -Werror
            -Wno-unused-parameter -Wno-missing-field-initializers
            -Wno-class-memaccess -Wno-cast-function-type -Wno-sign-compare
            -Wno-free-nonheap-object
        )
    endif()
endfunction()

include_directories(${CMAKE_CURRENT_SOURCE_DIR}/include)

enable_testing()

# 1. All 26 standalone sovereign driver verification suites
add_subdirectory(drivers/acpi)
add_subdirectory(drivers/amx)
add_subdirectory(drivers/bluetooth)
add_subdirectory(drivers/bypassio)
add_subdirectory(drivers/cet)
add_subdirectory(drivers/cxl)
add_subdirectory(drivers/dsa)
add_subdirectory(drivers/graphics)
add_subdirectory(drivers/hdaudio)
add_subdirectory(drivers/hfi)
add_subdirectory(drivers/iommu)
add_subdirectory(drivers/ndis)
add_subdirectory(drivers/npu)
add_subdirectory(drivers/nvme)
add_subdirectory(drivers/pci)
add_subdirectory(drivers/pluton)
add_subdirectory(drivers/pmem)
add_subdirectory(drivers/qat)
add_subdirectory(drivers/rdma)
add_subdirectory(drivers/sriov)
add_subdirectory(drivers/tee)
add_subdirectory(drivers/ucsi)
add_subdirectory(drivers/usb)
add_subdirectory(drivers/usb4)
add_subdirectory(drivers/wdf)
add_subdirectory(drivers/wifi)

# 2. Master combined driver test suite across all 26 subsystems
add_executable(micant_drivers_all_tests tests/test_all_drivers.cpp)
micant_apply_strict_warnings(micant_drivers_all_tests)
add_test(NAME AllDriversMasterSuite COMMAND micant_drivers_all_tests)

# 3. Milestone 21 Canonical DDK ABI & Hardened Bare-Metal Driver Suite
add_executable(test_ddk_abi tests/test_ddk_abi.cpp)
micant_apply_strict_warnings(test_ddk_abi)
add_test(NAME Milestone21_DDK_And_BareMetal_ABI COMMAND test_ddk_abi)

# 4. Freestanding Header Compilation Verification (-ffreestanding -fno-exceptions -fno-rtti -Werror)
add_library(micant_freestanding_headers_verify OBJECT tests/test_freestanding_headers.cpp)
target_include_directories(micant_freestanding_headers_verify PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
if(NOT MSVC)
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        target_compile_options(micant_freestanding_headers_verify PRIVATE
            -ffreestanding -fno-exceptions -fno-rtti
            -Wall -Wextra -Wpedantic -Werror
            -Wno-unused-parameter -Wno-missing-field-initializers
            -Wno-gnu-anonymous-struct -Wno-nested-anon-types
            -Wno-language-extension-token
        )
    else()
        target_compile_options(micant_freestanding_headers_verify PRIVATE
            -ffreestanding -fno-exceptions -fno-rtti
            -Wall -Wextra -Werror
            -Wno-unused-parameter -Wno-missing-field-initializers
        )
    endif()
    if(WIN32)
        target_compile_definitions(micant_freestanding_headers_verify PRIVATE _HAS_EXCEPTIONS=0)
    endif()
else()
    target_compile_options(micant_freestanding_headers_verify PRIVATE /W4 /WX /wd4201 /wd4100)
endif()

# 4b. xHCI Bare-Metal Driver (-fno-exceptions -fno-rtti -Werror across all compilers)
add_library(micant_xhci_noexcept_verify OBJECT tests/test_xhci_noexcept_verify.cpp)
target_include_directories(micant_xhci_noexcept_verify PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
if(NOT MSVC)
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        target_compile_options(micant_xhci_noexcept_verify PRIVATE
            -ffreestanding -fno-exceptions -fno-rtti
            -Wall -Wextra -Wpedantic -Werror
            -Wno-unused-parameter -Wno-missing-field-initializers
            -Wno-gnu-anonymous-struct -Wno-nested-anon-types
            -Wno-language-extension-token
        )
    else()
        target_compile_options(micant_xhci_noexcept_verify PRIVATE
            -fno-exceptions -fno-rtti
            -Wall -Wextra -Werror
            -Wno-unused-parameter -Wno-missing-field-initializers
        )
    endif()
    if(WIN32)
        target_compile_definitions(micant_xhci_noexcept_verify PRIVATE _HAS_EXCEPTIONS=0)
    endif()
else()
    target_compile_options(micant_xhci_noexcept_verify PRIVATE /W4 /WX /wd4201 /wd4100)
endif()

# 5. Freestanding .sys Sample Driver Compilation Verification (all 20 DDK samples, 0 warnings / 0 errors)
set(MICANT_SYS_SAMPLE_SOURCES
    ddk/samples/driver_template.cpp
    ddk/samples/null_driver.cpp
    ddk/samples/beep_driver.cpp
    ddk/samples/micadiag_driver.cpp
    ddk/samples/crypto_driver.cpp
    ddk/samples/prismx_driver.cpp
    ddk/samples/ext4fs_driver.cpp
    ddk/samples/fltmgr_driver.cpp
    ddk/samples/tcpip_driver.cpp
    ddk/samples/win32k_driver.cpp
    ddk/samples/storport_driver.cpp
    ddk/samples/partmgr_driver.cpp
    ddk/samples/mountmgr_driver.cpp
    ddk/samples/ntfs_driver.cpp
    ddk/samples/hdaudio_driver.cpp
    ddk/samples/xhci_driver.cpp
    ddk/samples/usbhub_driver.cpp
    ddk/samples/etwdrv_driver.cpp
    ddk/samples/ksecdd_driver.cpp
    ddk/samples/ci_driver.cpp
)
add_library(micant_sys_samples_compile_verify OBJECT ${MICANT_SYS_SAMPLE_SOURCES})
target_include_directories(micant_sys_samples_compile_verify PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
if(NOT MSVC)
    target_compile_options(micant_sys_samples_compile_verify PRIVATE
        -ffreestanding -fno-exceptions -fno-rtti -fno-stack-protector
        -Wall -Wextra -Wpedantic -Werror
    )
    if(WIN32)
        target_compile_definitions(micant_sys_samples_compile_verify PRIVATE _HAS_EXCEPTIONS=0)
    else()
        # Allow PE32+ __declspec(dllimport); prismx_rt.hpp natively guards GCC freestanding SSE2
        target_compile_options(micant_sys_samples_compile_verify PRIVATE "-D__declspec(x)=")
    endif()
else()
    target_compile_options(micant_sys_samples_compile_verify PRIVATE /W4 /WX)
endif()

# 6. Zero-Drift Layout Verification & Optional PE32+ .sys Linking + PE Binary Validation
find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_FOUND)
    add_test(
        NAME VerifyZeroDriftLayout
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check_zero_drift.py
    )

    if(MICANT_BUILD_PE_SYS)
        find_program(MICANT_CLANGXX NAMES clang++ clang++-19 clang++-18 clang++-17 HINTS "C:/Program Files/LLVM/bin")
        find_program(MICANT_DLLTOOL NAMES llvm-dlltool llvm-dlltool-19 llvm-dlltool-18 llvm-dlltool-17 HINTS "C:/Program Files/LLVM/bin")
        find_program(MICANT_LLD_LINK NAMES lld-link lld-link-19 lld-link-18 lld-link-17 HINTS "C:/Program Files/LLVM/bin")
        find_program(MICANT_LD_LLD NAMES ld.lld ld.lld-19 ld.lld-18 ld.lld-17 HINTS "C:/Program Files/LLVM/bin")

        if(MICANT_CLANGXX AND (MICANT_DLLTOOL OR WIN32) AND (MICANT_LD_LLD OR MICANT_LLD_LINK))
            set(MICANT_SYS_OUT_DIR "${CMAKE_CURRENT_BINARY_DIR}/sys")
            set(MICANT_SYS_OUTPUTS
                "${MICANT_SYS_OUT_DIR}/driver_template.sys"
                "${MICANT_SYS_OUT_DIR}/null.sys"
                "${MICANT_SYS_OUT_DIR}/beep.sys"
                "${MICANT_SYS_OUT_DIR}/micadiag.sys"
                "${MICANT_SYS_OUT_DIR}/micacrypto.sys"
                "${MICANT_SYS_OUT_DIR}/prismx.sys"
                "${MICANT_SYS_OUT_DIR}/ext4fs.sys"
                "${MICANT_SYS_OUT_DIR}/fltmgr.sys"
                "${MICANT_SYS_OUT_DIR}/tcpip.sys"
                "${MICANT_SYS_OUT_DIR}/win32k.sys"
                "${MICANT_SYS_OUT_DIR}/storport.sys"
                "${MICANT_SYS_OUT_DIR}/partmgr.sys"
                "${MICANT_SYS_OUT_DIR}/mountmgr.sys"
                "${MICANT_SYS_OUT_DIR}/ntfs.sys"
                "${MICANT_SYS_OUT_DIR}/hdaudio.sys"
                "${MICANT_SYS_OUT_DIR}/xhci.sys"
                "${MICANT_SYS_OUT_DIR}/usbhub.sys"
                "${MICANT_SYS_OUT_DIR}/etwdrv.sys"
                "${MICANT_SYS_OUT_DIR}/ksecdd.sys"
                "${MICANT_SYS_OUT_DIR}/ci.sys"
            )
            add_custom_command(
                OUTPUT ${MICANT_SYS_OUTPUTS}
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/build_sys_samples.py
                    --out-dir "${MICANT_SYS_OUT_DIR}"
                    --clangxx "${MICANT_CLANGXX}"
                DEPENDS
                    ${CMAKE_CURRENT_SOURCE_DIR}/ddk/ntoskrnl.def
                    ${CMAKE_CURRENT_SOURCE_DIR}/include/micant/shared/abi/ddk.hpp
                    ${CMAKE_CURRENT_SOURCE_DIR}/include/micant/shared/abi/net_stack.hpp
                    ${CMAKE_CURRENT_SOURCE_DIR}/include/micant/shared/abi/win32k_dwm.hpp
                    ${CMAKE_CURRENT_SOURCE_DIR}/include/micant/shared/abi/storage_stack.hpp
                    ${CMAKE_CURRENT_SOURCE_DIR}/include/micant/shared/abi/audio_usb.hpp
                    ${CMAKE_CURRENT_SOURCE_DIR}/include/micant/shared/abi/dbg_etw.hpp
                    ${CMAKE_CURRENT_SOURCE_DIR}/include/micant/shared/abi/cng_ci.hpp
                    ${CMAKE_CURRENT_SOURCE_DIR}/include/micant/shared/prismx_rt.hpp
                    ${CMAKE_CURRENT_SOURCE_DIR}/scripts/build_sys_samples.py
                    ${MICANT_SYS_SAMPLE_SOURCES}
                COMMENT "Linking 20 freestanding PE32+ IMAGE_SUBSYSTEM_NATIVE .sys drivers with ntoskrnl.exe IAT"
                VERBATIM
            )
            add_custom_target(micant_pe_sys_drivers ALL DEPENDS ${MICANT_SYS_OUTPUTS})
            add_test(
                NAME VerifyPeSysDrivers
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/verify_sys_pe.py "${MICANT_SYS_OUT_DIR}"
            )
        else()
            message(STATUS "Skipping PE32+ .sys binary linking (Clang+LLD not all detected; freestanding object compilation still enforced)")
        endif()
    endif()
endif()
