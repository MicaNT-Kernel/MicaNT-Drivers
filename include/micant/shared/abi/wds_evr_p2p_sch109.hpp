#pragma once
// ============================================================================
// MicaNT: Milestone 109 Shared ABI — DOUBLE LANDMARK!
//   LANDMARK 150 Sovereign Known System32 DLLs:
//     wdsclientapi.dll (147th), evr.dll      (148th),
//     p2p.dll          (149th), schannel.dll (#150 LANDMARK!)
//   165 API-Set v6 Contracts | LANDMARK 504 Unique WDK Exports (500+!)
//   500 Dynamic micadiag.sys ntoskrnl.exe IAT Imports!
//   Extended 16-Bit Handle Tags: 0xFF0D (WDS) / 0xFF0E (EVR) / 0xFF0F (P2P)
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M109_MAGIC = 0x4D313039u; // 'M109'
inline constexpr uint32_t MICA_IOCTL_DIAG_M109_WDK_AUDIT = 0x0022017Cu;

// Disjoint Extended 16-Bit Per-PID Handle Tags under 0xFF000000ULL
inline constexpr uint64_t MICA_WDS_HANDLE_TAG = 0xFF0D0000ULL;
inline constexpr uint64_t MICA_EVR_HANDLE_TAG = 0xFF0E0000ULL;
inline constexpr uint64_t MICA_P2P_HANDLE_TAG = 0xFF0F0000ULL;

// Op codes for NtWdsEvrP2pSchOpMica (SSN 0x14A)
inline constexpr uint32_t MICA_M109_OP_WDS_OPEN  = 1u;
inline constexpr uint32_t MICA_M109_OP_WDS_CLOSE = 2u;
inline constexpr uint32_t MICA_M109_OP_WDS_NOTE  = 3u;
inline constexpr uint32_t MICA_M109_OP_EVR_OPEN  = 4u;
inline constexpr uint32_t MICA_M109_OP_EVR_CLOSE = 5u;
inline constexpr uint32_t MICA_M109_OP_EVR_NOTE  = 6u;
inline constexpr uint32_t MICA_M109_OP_P2P_OPEN  = 7u;
inline constexpr uint32_t MICA_M109_OP_P2P_CLOSE = 8u;
inline constexpr uint32_t MICA_M109_OP_P2P_NOTE  = 9u;
inline constexpr uint32_t MICA_M109_OP_SCH_NOTE  = 10u;

// Authentic Windows NT KDPC_WATCHDOG_INFORMATION (20 bytes)
struct MicaDpcWatchdogInfo {
    uint32_t dpcTimeLimit;
    uint32_t dpcTimeCount;
    uint32_t dpcWatchdogLimit;
    uint32_t dpcWatchdogCount;
    uint32_t reserved;
};
static_assert(sizeof(MicaDpcWatchdogInfo) == 20u, "MicaDpcWatchdogInfo must be 20 bytes");

#pragma pack(push, 1)

struct MicaWdsEvrP2pSchOpReq {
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
static_assert(sizeof(MicaWdsEvrP2pSchOpReq) == 256u, "MicaWdsEvrP2pSchOpReq must be 256 bytes");

struct MicaM109Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t wdsOps;
    uint32_t evrOps;
    uint32_t p2pOps;
    uint32_t schannelOps;
    uint32_t wdsHandlesActive;
    uint32_t evrHandlesActive;
    uint32_t p2pHandlesActive;
    uint32_t reclaimedWds;
    uint32_t reclaimedEvr;
    uint32_t reclaimedP2p;
    uint32_t apOpsTotal;
    uint32_t wdk504LandmarkCalls;
    uint32_t wdsObjectsOpened;
    uint32_t evrObjectsOpened;
    uint32_t p2pObjectsOpened;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM109Telemetry) == 96u, "MicaM109Telemetry must be 96 bytes");

struct MicaM109WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t dynRoutineOk;
    uint32_t sysSizeCpuOk;
    uint32_t watchdogDevOk;
    uint32_t dosAnsiOk;
    uint32_t maxProcessors;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM109WdkAuditReply) == 64u, "MicaM109WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
