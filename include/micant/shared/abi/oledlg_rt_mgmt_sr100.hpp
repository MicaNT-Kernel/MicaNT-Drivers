#pragma once
// ============================================================================
// MicaNT: Shared ABI — Milestone 100 CENTURY SEAL: OleDlg, RtUtils, MgmtAPI,
// & SRClient (114 Sovereign Known System32 DLLs, 129 API-Sets, LANDMARK 432 WDK!)
// (include/micant/shared/abi/oledlg_rt_mgmt_sr100.hpp)
//
// Zero host STL, freestanding C++23, shared identically between ntoskrnl.exe,
// System32 DLLs (oledlg/rtutils/mgmtapi/srclient), micadiag.sys, & MicaNT-Drivers.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M100_MAGIC               = 0x4D313030u; // 'M100'
inline constexpr uint32_t MICA_IOCTL_DIAG_M100_WDK_AUDIT = 0x00220158u;

// Disjoint per-PID Ring-0 handle tags (strictly non-overlapping with 0x01..0xE0)
inline constexpr uint64_t MICA_RTUTILS_HANDLE_TAG       = 0xE2000000ULL;
inline constexpr uint64_t MICA_MGMTAPI_HANDLE_TAG       = 0xE4000000ULL;
inline constexpr uint64_t MICA_SRCLIENT_HANDLE_TAG      = 0xE6000000ULL;

// SMAP-hardened Milestone 100 syscall numbers (BSP & AP Cores 1..3)
inline constexpr uint32_t MICA_SSN_OLERTMGMTSR_OP       = 0x138u;
inline constexpr uint32_t MICA_SSN_QUERY_M100_TELEMETRY = 0x139u;

// Operation opcodes for NtOleRtMgmtSrOpMica (0x138)
inline constexpr uint32_t MICA_M100_OP_OLEDLG_NOTE      = 1u;
inline constexpr uint32_t MICA_M100_OP_RT_LOG_OPEN      = 10u;
inline constexpr uint32_t MICA_M100_OP_RT_LOG_CLOSE     = 11u;
inline constexpr uint32_t MICA_M100_OP_RT_LOG_EVENT     = 12u;
inline constexpr uint32_t MICA_M100_OP_RT_TRACE_OPEN    = 13u;
inline constexpr uint32_t MICA_M100_OP_RT_TRACE_CLOSE   = 14u;
inline constexpr uint32_t MICA_M100_OP_MGMT_OPEN        = 20u;
inline constexpr uint32_t MICA_M100_OP_MGMT_CLOSE       = 21u;
inline constexpr uint32_t MICA_M100_OP_MGMT_REQUEST     = 22u;
inline constexpr uint32_t MICA_M100_OP_SR_SET_RP        = 30u;
inline constexpr uint32_t MICA_M100_OP_SR_REMOVE_RP     = 31u;
inline constexpr uint32_t MICA_M100_OP_SR_SET_STATE     = 32u;
inline constexpr uint32_t MICA_M100_OP_SR_OPEN_SNAP     = 33u;
inline constexpr uint32_t MICA_M100_OP_SR_CLOSE_SNAP    = 34u;

// Natural-aligned CPTABLEINFO ABI subset for RtlCustomCPToUnicodeN / RtlUnicodeToCustomCPN (64 B)
struct MicaCpTableInfo {
    uint16_t  codePage;
    uint16_t  maximumCharacterSize;
    uint16_t  defaultChar;
    uint16_t  uniDefaultChar;
    uint16_t  transDefaultChar;
    uint16_t  transUniDefaultChar;
    uint16_t  dbcsCodePage;
    uint8_t   leadByte[12];
    uint16_t  reserved0;
    uint32_t  reserved1;
    uint16_t* multiByteTable; // Optional 256-entry SBCS -> UTF-16LE map
    uint8_t*  wideCharTable;  // Optional 256-entry Latin-1 UTF-16LE -> SBCS map
    uint16_t* dbcsOffsets;
    uint16_t* oemTable;
};
static_assert(sizeof(MicaCpTableInfo) == 64u, "MicaCpTableInfo must be 64 bytes");

struct MicaOleRtMgmtSrOpReq {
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
static_assert(sizeof(MicaOleRtMgmtSrOpReq) == 256u, "MicaOleRtMgmtSrOpReq must be 256 bytes");

struct MicaM100Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;     // 114
    uint32_t apiSetCount;       // 129
    uint32_t wdkExportCount;    // 432
    uint32_t oleDlgOps;
    uint32_t rtUtilsOps;
    uint32_t mgmtApiOps;
    uint32_t srClientOps;
    uint32_t rtHandlesActive;
    uint32_t mgmtHandlesActive;
    uint32_t srHandlesActive;
    uint32_t totalRestorePoints;
    uint32_t reclaimedRt;
    uint32_t reclaimedMgmt;
    uint32_t reclaimedSr;
    uint32_t apOpsTotal;
    uint32_t wdkCpNlsCalls;
    uint32_t srEnabled;
    uint32_t reserved0;
    uint32_t reserved1;
    uint64_t lastSeqNumber;
    uint64_t reserved2;
};
static_assert(sizeof(MicaM100Telemetry) == 96u, "MicaM100Telemetry must be 96 bytes");

struct MicaM100WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t ansiSizeBytes;
    uint32_t uniSizeBytes;
    uint32_t oemSizeBytes;
    uint32_t oemUniSizeBytes;
    uint32_t customCpDecLen;
    uint32_t customCpEncLen;
    uint32_t validOemOk;
    uint32_t upcaseOemOk;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint64_t upcaseOemHash;
    uint64_t reserved;
};
static_assert(sizeof(MicaM100WdkAuditReply) == 64u, "MicaM100WdkAuditReply must be 64 bytes");

} // namespace micant::abi
