#pragma once
// ============================================================================
// MicaNT: Milestone 118 LANDMARK (200+ API-Sets -> 201! | 186 DLLs | 576 WDK!)
//   186 Sovereign Known System32 DLLs:
//     d3dcompiler_41.dll (183rd), dpnet.dll    (184th),
//     ntdsbcli.dll       (185th), wmi.dll      (186th)
//   LANDMARK 201 API-Set v6 Contracts | LANDMARK 576 Unique WDK Exports (572 IAT)
//   Extended 16-Bit Handle Tags: 0xFF28 (DPNET) / 0xFF29 (NTDSBK) / 0xFF2A (WMITRACE)
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M118_MAGIC = 0x4D313138u; // 'M118'
inline constexpr uint32_t MICA_IOCTL_DIAG_M118_WDK_AUDIT = 0x002201A0u;

// Disjoint Extended 16-Bit Per-PID Handle Tags under 0xFF000000ULL
inline constexpr uint64_t MICA_DPNET_HANDLE_TAG    = 0xFF280000ULL;
inline constexpr uint64_t MICA_NTDSBK_HANDLE_TAG   = 0xFF290000ULL;
inline constexpr uint64_t MICA_WMITRACE_HANDLE_TAG = 0xFF2A0000ULL;

// Op codes for NtD3dc41DpnetNtdsbWmiOpMica (SSN 0x15C)
inline constexpr uint32_t MICA_M118_OP_D3DC41_NOTE    = 1u;
inline constexpr uint32_t MICA_M118_OP_DPNET_OPEN     = 2u;
inline constexpr uint32_t MICA_M118_OP_DPNET_CLOSE    = 3u;
inline constexpr uint32_t MICA_M118_OP_DPNET_NOTE     = 4u;
inline constexpr uint32_t MICA_M118_OP_NTDSBK_OPEN    = 5u;
inline constexpr uint32_t MICA_M118_OP_NTDSBK_CLOSE   = 6u;
inline constexpr uint32_t MICA_M118_OP_NTDSBK_NOTE    = 7u;
inline constexpr uint32_t MICA_M118_OP_WMITRACE_OPEN  = 8u;
inline constexpr uint32_t MICA_M118_OP_WMITRACE_CLOSE = 9u;
inline constexpr uint32_t MICA_M118_OP_WMITRACE_NOTE  = 10u;

#pragma pack(push, 1)

struct MicaIoRemoveLock {
    uint32_t removed;
    uint32_t ioCount;
    uint32_t allocateTag;
    uint32_t maxLockedMinutes;
    uint64_t lastTag;
    uint64_t highWatermark;
};
static_assert(sizeof(MicaIoRemoveLock) == 32u, "MicaIoRemoveLock must be 32 bytes");

struct MicaConfigInfo {
    uint32_t diskCount;
    uint32_t floppyCount;
    uint32_t cdRomCount;
    uint32_t tapeCount;
    uint32_t scsiPortCount;
    uint32_t serialCount;
    uint32_t parallelCount;
    uint32_t flags;
};
static_assert(sizeof(MicaConfigInfo) == 32u, "MicaConfigInfo must be 32 bytes");

struct MicaD3dc41DpnetNtdsbWmiOpReq {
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
static_assert(sizeof(MicaD3dc41DpnetNtdsbWmiOpReq) == 256u, "MicaD3dc41DpnetNtdsbWmiOpReq must be 256 bytes");

struct MicaM118Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t d3dc41Ops;
    uint32_t dpnetOps;
    uint32_t ntdsbkOps;
    uint32_t wmiOps;
    uint32_t dpnetActive;
    uint32_t ntdsbkActive;
    uint32_t wmiActive;
    uint32_t reclaimedDpnet;
    uint32_t reclaimedNtdsbk;
    uint32_t reclaimedWmi;
    uint32_t apOpsTotal;
    uint32_t wdk576Calls;
    uint32_t dpnetOpened;
    uint32_t ntdsbkOpened;
    uint32_t wmiOpened;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM118Telemetry) == 96u, "MicaM118Telemetry must be 96 bytes");

struct MicaM118WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t regAndPhysOk;
    uint32_t configInfoOk;
    uint32_t procIndexMapOk;
    uint32_t removeLockOk;
    uint32_t diskCount;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM118WdkAuditReply) == 64u, "MicaM118WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
