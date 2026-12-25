#pragma once
// ============================================================================
// MicaNT: Shared ABI — Milestone 102: NewDev, LoadPerf (#120!), OdbcCP32 & PrntVpt
// (LANDMARK 122 Sovereign Known System32 DLLs, 137 API-Sets, LANDMARK 448 WDK!)
// (include/micant/shared/abi/ndev_lperf_odbcc_pt102.hpp)
//
// Zero host STL, freestanding C++23, shared identically between ntoskrnl.exe,
// System32 DLLs (newdev/loadperf/odbccp32/prntvpt), micadiag.sys, & MicaNT-Drivers.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M102_MAGIC                = 0x4D313032u; // 'M102'
inline constexpr uint32_t MICA_IOCTL_DIAG_M102_WDK_AUDIT = 0x00220160u;

// Disjoint per-PID Ring-0 handle tags (strictly non-overlapping with 0x01..0xEC)
inline constexpr uint64_t MICA_NEWDEV_HANDLE_TAG         = 0xEE000000ULL;
inline constexpr uint64_t MICA_LOADPERF_HANDLE_TAG       = 0xF0000000ULL;
inline constexpr uint64_t MICA_PRNTVPT_HANDLE_TAG        = 0xF2000000ULL;

// SMAP-hardened Milestone 102 syscall numbers (BSP & AP Cores 1..3)
inline constexpr uint32_t MICA_SSN_NDEVLPERFODBCCPT_OP   = 0x13Cu;
inline constexpr uint32_t MICA_SSN_QUERY_M102_TELEMETRY  = 0x13Du;

// Operation opcodes for NtNdevLperfOdbccPtOpMica (0x13C)
inline constexpr uint32_t MICA_M102_OP_NEWDEV_OPEN       = 1u;
inline constexpr uint32_t MICA_M102_OP_NEWDEV_CLOSE      = 2u;
inline constexpr uint32_t MICA_M102_OP_NEWDEV_UPDATE     = 3u;
inline constexpr uint32_t MICA_M102_OP_LPERF_ACQUIRE     = 10u;
inline constexpr uint32_t MICA_M102_OP_LPERF_RELEASE     = 11u;
inline constexpr uint32_t MICA_M102_OP_LPERF_NOTE        = 12u;
inline constexpr uint32_t MICA_M102_OP_ODBCC_NOTE        = 20u;
inline constexpr uint32_t MICA_M102_OP_PT_OPEN           = 30u;
inline constexpr uint32_t MICA_M102_OP_PT_CLOSE          = 31u;
inline constexpr uint32_t MICA_M102_OP_PT_QUERY          = 32u;

// Binary-exact Windows NT RTL_OSVERSIONINFOEXW (284 B)
struct MicaRtlOsVersionInfoExW {
    uint32_t dwOSVersionInfoSize;
    uint32_t dwMajorVersion;
    uint32_t dwMinorVersion;
    uint32_t dwBuildNumber;
    uint32_t dwPlatformId;
    uint16_t szCSDVersion[128];
    uint16_t wServicePackMajor;
    uint16_t wServicePackMinor;
    uint16_t wSuiteMask;
    uint8_t  wProductType;
    uint8_t  wReserved;
};
static_assert(sizeof(MicaRtlOsVersionInfoExW) == 284u, "MicaRtlOsVersionInfoExW must be 284 bytes");

struct MicaNdevLperfOdbccPtOpReq {
    uint32_t magic;
    uint32_t op;
    uint32_t flags;
    uint32_t arg0;
    uint64_t handle;
    uint64_t param1;
    uint64_t param2;
    uint64_t result0;
    uint32_t result1;
    uint32_t result2;
    uint32_t statusOut;
    uint32_t pad0;
    char     text[192];
};
static_assert(sizeof(MicaNdevLperfOdbccPtOpReq) == 256u, "MicaNdevLperfOdbccPtOpReq must be 256 bytes");

struct MicaM102Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;     // 122 (120+ LANDMARK!)
    uint32_t apiSetCount;       // 137
    uint32_t wdkExportCount;    // 448
    uint32_t newDevOps;
    uint32_t loadPerfOps;
    uint32_t odbcCpOps;
    uint32_t prntVptOps;
    uint32_t newDevHandlesActive;
    uint32_t loadPerfHandlesActive;
    uint32_t prntVptHandlesActive;
    uint32_t totalDriversUpdated;
    uint32_t reclaimedNewDev;
    uint32_t reclaimedLoadPerf;
    uint32_t reclaimedPrntVpt;
    uint32_t apOpsTotal;
    uint32_t wdkVerOemCalls;
    uint32_t reserved0;
    uint32_t reserved1;
    uint32_t reserved2;
    uint64_t reserved3;
    uint64_t reserved4;
};
static_assert(sizeof(MicaM102Telemetry) == 96u, "MicaM102Telemetry must be 96 bytes");

struct MicaM102WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t oemRoundTripOk;
    uint32_t intPtrHexLen;
    uint32_t relSdControl;
    uint32_t curUserKeyLen;
    uint32_t verMatchOk;
    uint32_t verMismatchRejected;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint64_t condMaskBuilt;
    uint64_t reserved0;
    uint64_t reserved1;
};
static_assert(sizeof(MicaM102WdkAuditReply) == 64u, "MicaM102WdkAuditReply must be 64 bytes");

} // namespace micant::abi
