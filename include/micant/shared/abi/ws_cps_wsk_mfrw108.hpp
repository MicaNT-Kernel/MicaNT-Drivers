#pragma once
// ============================================================================
// MicaNT: Milestone 108 Shared ABI — 146 Known DLLs & LANDMARK 496 WDK
//   146 Sovereign Known System32 DLLs:
//     webservices.dll (143rd), compstui.dll    (144th),
//     wsock32.dll     (145th), mfreadwrite.dll (146th)
//   161 API-Set v6 Contracts | 496 Unique WDK Exports (492 micadiag.sys IAT)
//   Extended 16-Bit Handle Tags: 0xFF0A (WSAPI) / 0xFF0B (WSOCK) / 0xFF0C (MFRW)
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M108_MAGIC = 0x4D313038u; // 'M108'
inline constexpr uint32_t MICA_IOCTL_DIAG_M108_WDK_AUDIT = 0x00220178u;

// Disjoint Extended 16-Bit Per-PID Handle Tags under 0xFF000000ULL
inline constexpr uint64_t MICA_WSAPI_HANDLE_TAG = 0xFF0A0000ULL;
inline constexpr uint64_t MICA_WSOCK_HANDLE_TAG = 0xFF0B0000ULL;
inline constexpr uint64_t MICA_MFRW_HANDLE_TAG  = 0xFF0C0000ULL;

// Op codes for NtWsCpsWskMfrwOpMica (SSN 0x148)
inline constexpr uint32_t MICA_M108_OP_WS_OPEN    = 1u;
inline constexpr uint32_t MICA_M108_OP_WS_CLOSE   = 2u;
inline constexpr uint32_t MICA_M108_OP_WS_NOTE    = 3u;
inline constexpr uint32_t MICA_M108_OP_CPS_NOTE   = 4u;
inline constexpr uint32_t MICA_M108_OP_WSK_OPEN   = 5u;
inline constexpr uint32_t MICA_M108_OP_WSK_CLOSE  = 6u;
inline constexpr uint32_t MICA_M108_OP_WSK_NOTE   = 7u;
inline constexpr uint32_t MICA_M108_OP_MFRW_OPEN  = 8u;
inline constexpr uint32_t MICA_M108_OP_MFRW_CLOSE = 9u;
inline constexpr uint32_t MICA_M108_OP_MFRW_NOTE  = 10u;

// Authentic x64 SLIST_ENTRY / SLIST_HEADER (16-byte aligned) for M108 WDK SList suite
struct alignas(16) MicaSListEntry {
    MicaSListEntry* next;
};

struct alignas(16) MicaSListHeader {
    uint64_t alignment; // [0..15]: depth, [16..31]: sequence, [32..63]: reserved
    uint64_t region;    // pointer to first MicaSListEntry
};
static_assert(sizeof(MicaSListHeader) == 16u, "MicaSListHeader must be 16 bytes on x64");

#pragma pack(push, 1)

struct MicaWsCpsWskMfrwOpReq {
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
static_assert(sizeof(MicaWsCpsWskMfrwOpReq) == 256u, "MicaWsCpsWskMfrwOpReq must be 256 bytes");

struct MicaM108Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t webservicesOps;
    uint32_t compstuiOps;
    uint32_t wsock32Ops;
    uint32_t mfreadwriteOps;
    uint32_t wsHandlesActive;
    uint32_t wskHandlesActive;
    uint32_t mfrwHandlesActive;
    uint32_t reclaimedWs;
    uint32_t reclaimedWsk;
    uint32_t reclaimedMfrw;
    uint32_t apOpsTotal;
    uint32_t wdkSListAlignCalls;
    uint32_t wsObjectsOpened;
    uint32_t wskSocketsOpened;
    uint32_t mfrwObjectsOpened;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM108Telemetry) == 96u, "MicaM108Telemetry must be 96 bytes");

struct MicaM108WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t pushPopOk;
    uint32_t depthFlushOk;
    uint32_t alignOk;
    uint32_t sharedDataAlign;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[8];
};
static_assert(sizeof(MicaM108WdkAuditReply) == 64u, "MicaM108WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
