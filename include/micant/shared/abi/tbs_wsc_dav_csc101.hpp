#pragma once
// ============================================================================
// MicaNT: Shared ABI — Milestone 101: TBS (TPM 2.0), WSCAPI, DavClnt & CscApi
// (118 Sovereign Known System32 DLLs, 133 API-Sets, LANDMARK 440-Export WDK!)
// (include/micant/shared/abi/tbs_wsc_dav_csc101.hpp)
//
// Zero host STL, freestanding C++23, shared identically between ntoskrnl.exe,
// System32 DLLs (tbs/wscapi/davclnt/cscapi), micadiag.sys, & MicaNT-Drivers.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M101_MAGIC                = 0x4D313031u; // 'M101'
inline constexpr uint32_t MICA_IOCTL_DIAG_M101_WDK_AUDIT = 0x0022015Cu;

// Disjoint per-PID Ring-0 handle tags (strictly non-overlapping with 0x01..0xE6)
inline constexpr uint64_t MICA_TBS_HANDLE_TAG            = 0xE8000000ULL;
inline constexpr uint64_t MICA_WSC_HANDLE_TAG            = 0xEA000000ULL;
inline constexpr uint64_t MICA_DAV_HANDLE_TAG            = 0xEC000000ULL;

// SMAP-hardened Milestone 101 syscall numbers (BSP & AP Cores 1..3)
inline constexpr uint32_t MICA_SSN_TBSWSCDAVCSC_OP       = 0x13Au;
inline constexpr uint32_t MICA_SSN_QUERY_M101_TELEMETRY  = 0x13Bu;

// Operation opcodes for NtTbsWscDavCscOpMica (0x13A)
inline constexpr uint32_t MICA_M101_OP_TBS_OPEN          = 1u;
inline constexpr uint32_t MICA_M101_OP_TBS_CLOSE         = 2u;
inline constexpr uint32_t MICA_M101_OP_TBS_SUBMIT        = 3u;
inline constexpr uint32_t MICA_M101_OP_TBS_INFO          = 4u;
inline constexpr uint32_t MICA_M101_OP_WSC_REG           = 10u;
inline constexpr uint32_t MICA_M101_OP_WSC_UNREG         = 11u;
inline constexpr uint32_t MICA_M101_OP_WSC_HEALTH        = 12u;
inline constexpr uint32_t MICA_M101_OP_DAV_REG           = 20u;
inline constexpr uint32_t MICA_M101_OP_DAV_UNREG         = 21u;
inline constexpr uint32_t MICA_M101_OP_DAV_NOTE          = 22u;
inline constexpr uint32_t MICA_M101_OP_CSC_SET_STATE     = 30u;
inline constexpr uint32_t MICA_M101_OP_CSC_QUERY         = 31u;

// Natural-aligned RTL_QUERY_REGISTRY_TABLE ABI for RtlQueryRegistryValues (56 B)
using MicaRtlQueryRegRoutine = int32_t (*)(
    const uint16_t* valueName,
    uint32_t valueType,
    void* valueData,
    uint32_t valueLength,
    void* context,
    void* entryContext
) noexcept;

struct MicaRtlQueryRegTable {
    MicaRtlQueryRegRoutine queryRoutine;
    uint32_t               flags;         // 0x20 = RTL_QUERY_REGISTRY_DIRECT
    const uint16_t*        name;
    void*                  entryContext;
    uint32_t               defaultType;
    void*                  defaultData;
    uint32_t               defaultLength;
};
static_assert(sizeof(MicaRtlQueryRegTable) == 56u, "MicaRtlQueryRegTable must be 56 bytes");

struct MicaTbsWscDavCscOpReq {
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
static_assert(sizeof(MicaTbsWscDavCscOpReq) == 256u, "MicaTbsWscDavCscOpReq must be 256 bytes");

struct MicaM101Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;     // 118
    uint32_t apiSetCount;       // 133
    uint32_t wdkExportCount;    // 440
    uint32_t tbsOps;
    uint32_t wscOps;
    uint32_t davOps;
    uint32_t cscOps;
    uint32_t tbsHandlesActive;
    uint32_t wscHandlesActive;
    uint32_t davHandlesActive;
    uint32_t cscEnabled;
    uint32_t reclaimedTbs;
    uint32_t reclaimedWsc;
    uint32_t reclaimedDav;
    uint32_t apOpsTotal;
    uint32_t wdkRegAltCalls;
    uint32_t tpmCommandsSubmitted;
    uint32_t reserved0;
    uint32_t reserved1;
    uint64_t reserved2;
    uint64_t reserved3;
};
static_assert(sizeof(MicaM101Telemetry) == 96u, "MicaM101Telemetry must be 96 bytes");

struct MicaM101WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t regCreateCheckOk;
    uint32_t regWriteQueryDelOk;
    uint32_t queriedDwordVal;
    uint32_t ansiCharUni;
    int32_t  altCmpLess;
    int32_t  altCmpEqual;
    int32_t  altCmpGreater;
    uint32_t countedOemLen;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint64_t reserved0;
    uint64_t reserved1;
};
static_assert(sizeof(MicaM101WdkAuditReply) == 64u, "MicaM101WdkAuditReply must be 64 bytes");

} // namespace micant::abi
