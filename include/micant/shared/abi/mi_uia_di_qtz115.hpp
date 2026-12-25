#pragma once
// ============================================================================
// MicaNT: Milestone 115 Shared ABI & LANDMARK 552 WDK!
//   174 Sovereign Known System32 DLLs:
//     mi.dll                (171st), uiautomationcore.dll (172nd),
//     dinput.dll            (173rd), quartz.dll           (174th)
//   189 API-Set v6 Contracts | LANDMARK 552 Unique WDK Exports (548 IAT)
//   Extended 16-Bit Handle Tags: 0xFF1F (MIAPP) / 0xFF20 (UIA) / 0xFF21 (DINPUT)
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M115_MAGIC = 0x4D313135u; // 'M115'
inline constexpr uint32_t MICA_IOCTL_DIAG_M115_WDK_AUDIT = 0x00220194u;

// Disjoint Extended 16-Bit Per-PID Handle Tags under 0xFF000000ULL
inline constexpr uint64_t MICA_MIAPP_HANDLE_TAG  = 0xFF1F0000ULL;
inline constexpr uint64_t MICA_UIA_HANDLE_TAG    = 0xFF200000ULL;
inline constexpr uint64_t MICA_DINPUT7_HANDLE_TAG = 0xFF210000ULL;

// Op codes for NtMiUiaDiQtzOpMica (SSN 0x156)
inline constexpr uint32_t MICA_M115_OP_MI_OPEN   = 1u;
inline constexpr uint32_t MICA_M115_OP_MI_CLOSE  = 2u;
inline constexpr uint32_t MICA_M115_OP_MI_NOTE   = 3u;
inline constexpr uint32_t MICA_M115_OP_UIA_OPEN  = 4u;
inline constexpr uint32_t MICA_M115_OP_UIA_CLOSE = 5u;
inline constexpr uint32_t MICA_M115_OP_UIA_NOTE  = 6u;
inline constexpr uint32_t MICA_M115_OP_DI_OPEN   = 7u;
inline constexpr uint32_t MICA_M115_OP_DI_CLOSE  = 8u;
inline constexpr uint32_t MICA_M115_OP_DI_NOTE   = 9u;
inline constexpr uint32_t MICA_M115_OP_QTZ_NOTE  = 10u;

#pragma pack(push, 1)

struct MicaMiUiaDiQtzOpReq {
    uint32_t magic;
    uint32_t op;
    uint32_t flags;
    uint32_t arg0;
    uint64_t handle;
    uint64_t val64;
    uint64_t result0;
    uint32_t statusOut;
    uint32_t outCount;
    char     text[208];
};
static_assert(sizeof(MicaMiUiaDiQtzOpReq) == 256u, "MicaMiUiaDiQtzOpReq must be 256 bytes");

struct MicaM115Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t miOps;
    uint32_t uiaOps;
    uint32_t diOps;
    uint32_t qtzOps;
    uint32_t miHandlesActive;
    uint32_t uiaHandlesActive;
    uint32_t diHandlesActive;
    uint32_t reclaimedMi;
    uint32_t reclaimedUia;
    uint32_t reclaimedDi;
    uint32_t apOpsTotal;
    uint32_t wdk552Calls;
    uint32_t miOpened;
    uint32_t uiaOpened;
    uint32_t diOpened;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM115Telemetry) == 96u, "MicaM115Telemetry must be 96 bytes");

struct MicaM115WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t devStackOk;
    uint32_t invalPnpOk;
    uint32_t mapCacheOk;
    uint32_t cancelLockOk;
    uint32_t devMatchCount;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM115WdkAuditReply) == 64u, "MicaM115WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
