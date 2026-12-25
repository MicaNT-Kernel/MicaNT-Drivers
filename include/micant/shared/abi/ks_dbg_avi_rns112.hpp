#pragma once
// ============================================================================
// MicaNT: Milestone 112 Shared ABI — LANDMARK 162 Known DLLs (160+!) & 528 WDK
//   162 Sovereign Known System32 DLLs:
//     ksuser.dll   (159th), dbgeng.dll (#160 LANDMARK!),
//     avifil32.dll (161st), rpcns4.dll (162nd)
//   177 API-Set v6 Contracts | LANDMARK 528 Unique WDK Exports (524 IAT)
//   Extended 16-Bit Handle Tags: 0xFF16 (KS) / 0xFF17 (DBGENG) / 0xFF18 (RPCNS)
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M112_MAGIC = 0x4D313132u; // 'M112'
inline constexpr uint32_t MICA_IOCTL_DIAG_M112_WDK_AUDIT = 0x00220188u;

// Disjoint Extended 16-Bit Per-PID Handle Tags under 0xFF000000ULL
inline constexpr uint64_t MICA_KSUSER_HANDLE_TAG = 0xFF160000ULL;
inline constexpr uint64_t MICA_DBGENG_HANDLE_TAG = 0xFF170000ULL;
inline constexpr uint64_t MICA_RPCNS_HANDLE_TAG  = 0xFF180000ULL;

// Op codes for NtKsDbgAviRnsOpMica (SSN 0x150)
inline constexpr uint32_t MICA_M112_OP_KS_OPEN    = 1u;
inline constexpr uint32_t MICA_M112_OP_KS_CLOSE   = 2u;
inline constexpr uint32_t MICA_M112_OP_DBG_OPEN   = 3u;
inline constexpr uint32_t MICA_M112_OP_DBG_CLOSE  = 4u;
inline constexpr uint32_t MICA_M112_OP_DBG_NOTE   = 5u;
inline constexpr uint32_t MICA_M112_OP_AVI_NOTE   = 6u;
inline constexpr uint32_t MICA_M112_OP_RNS_OPEN   = 7u;
inline constexpr uint32_t MICA_M112_OP_RNS_CLOSE  = 8u;
inline constexpr uint32_t MICA_M112_OP_RNS_NOTE   = 9u;

#pragma pack(push, 1)

struct MicaKsDbgAviRnsOpReq {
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
static_assert(sizeof(MicaKsDbgAviRnsOpReq) == 256u, "MicaKsDbgAviRnsOpReq must be 256 bytes");

struct MicaM112Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t ksOps;
    uint32_t dbgengOps;
    uint32_t aviOps;
    uint32_t rpcnsOps;
    uint32_t ksHandlesActive;
    uint32_t dbgHandlesActive;
    uint32_t rnsHandlesActive;
    uint32_t reclaimedKs;
    uint32_t reclaimedDbg;
    uint32_t reclaimedRns;
    uint32_t apOpsTotal;
    uint32_t wdk528Calls;
    uint32_t ksOpened;
    uint32_t dbgOpened;
    uint32_t rnsOpened;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM112Telemetry) == 96u, "MicaM112Telemetry must be 96 bytes");

struct MicaM112WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t irpSizeInitOk;
    uint32_t stackLocOk;
    uint32_t fsdBuildOk;
    uint32_t ioctlBuildOk;
    uint32_t irpPacketSize;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM112WdkAuditReply) == 64u, "MicaM112WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
