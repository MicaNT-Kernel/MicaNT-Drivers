#pragma once
// ============================================================================
// MicaNT: Milestone 113 Shared ABI — 166 Known DLLs & LANDMARK 536 WDK!
//   166 Sovereign Known System32 DLLs:
//     rtm.dll    (163rd), mspatcha.dll  (164th),
//     mapi32.dll (165th), xinput9_1_0.dll (166th)
//   181 API-Set v6 Contracts | LANDMARK 536 Unique WDK Exports (532 IAT)
//   Extended 16-Bit Handle Tags: 0xFF19 (RTM) / 0xFF1A (MAPI) / 0xFF1B (RTMENUM)
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M113_MAGIC = 0x4D313133u; // 'M113'
inline constexpr uint32_t MICA_IOCTL_DIAG_M113_WDK_AUDIT = 0x0022018Cu;

// Disjoint Extended 16-Bit Per-PID Handle Tags under 0xFF000000ULL
inline constexpr uint64_t MICA_RTM_HANDLE_TAG     = 0xFF190000ULL;
inline constexpr uint64_t MICA_MAPI_HANDLE_TAG    = 0xFF1A0000ULL;
inline constexpr uint64_t MICA_RTMENUM_HANDLE_TAG = 0xFF1B0000ULL;

// Op codes for NtRtmPatMapiXi9OpMica (SSN 0x152)
inline constexpr uint32_t MICA_M113_OP_RTM_OPEN   = 1u;
inline constexpr uint32_t MICA_M113_OP_RTM_CLOSE  = 2u;
inline constexpr uint32_t MICA_M113_OP_RTME_OPEN  = 3u;
inline constexpr uint32_t MICA_M113_OP_RTME_CLOSE = 4u;
inline constexpr uint32_t MICA_M113_OP_RTM_NOTE   = 5u;
inline constexpr uint32_t MICA_M113_OP_PATCH_NOTE = 6u;
inline constexpr uint32_t MICA_M113_OP_MAPI_OPEN  = 7u;
inline constexpr uint32_t MICA_M113_OP_MAPI_CLOSE = 8u;
inline constexpr uint32_t MICA_M113_OP_MAPI_NOTE  = 9u;
inline constexpr uint32_t MICA_M113_OP_XI9_NOTE   = 10u;

#pragma pack(push, 1)

struct MicaRtmPatMapiXi9OpReq {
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
static_assert(sizeof(MicaRtmPatMapiXi9OpReq) == 256u, "MicaRtmPatMapiXi9OpReq must be 256 bytes");

struct MicaM113Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t rtmOps;
    uint32_t patchOps;
    uint32_t mapiOps;
    uint32_t xi9Ops;
    uint32_t rtmHandlesActive;
    uint32_t mapiHandlesActive;
    uint32_t rtmeHandlesActive;
    uint32_t reclaimedRtm;
    uint32_t reclaimedMapi;
    uint32_t reclaimedRtme;
    uint32_t apOpsTotal;
    uint32_t wdk536Calls;
    uint32_t rtmOpened;
    uint32_t mapiOpened;
    uint32_t rtmeOpened;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM113Telemetry) == 96u, "MicaM113Telemetry must be 96 bytes");

struct MicaM113WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t mdlPfnPendOk;
    uint32_t topLevelIrpOk;
    uint32_t reuseCancelOk;
    uint32_t reqPidTidOk;
    uint32_t requestorPid;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM113WdkAuditReply) == 64u, "MicaM113WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
