#pragma once
// ============================================================================
// MicaNT: Milestone 124 LANDMARK (#210 Sovereign Known System32 DLLs!!)
//   d3dx9_40.dll (207th), winhvemulation.dll (208th),
//   msdrm.dll (209th), dismapi.dll (#210 LANDMARK!)
//   225 API-Set v6 Contracts | 624 Unique WDK Exports (620 micadiag.sys IAT!)
//   Extended 16-Bit Handle Tags: 0xFF3A (WHVE) / 0xFF3B (MSDRM) / 0xFF3C (DISM)
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M124_MAGIC = 0x4D313234u; // 'M124'
inline constexpr uint32_t MICA_IOCTL_DIAG_M124_WDK_AUDIT = 0x002201B8u;

// Disjoint Extended 16-Bit Per-PID Handle Tags under 0xFF000000ULL
inline constexpr uint64_t MICA_WHVE_HANDLE_TAG  = 0xFF3A0000ULL;
inline constexpr uint64_t MICA_MSDRM_HANDLE_TAG = 0xFF3B0000ULL;
inline constexpr uint64_t MICA_DISM_HANDLE_TAG  = 0xFF3C0000ULL;

// Op codes for NtDx940WhveDrmDismOpMica (SSN 0x168)
inline constexpr uint32_t MICA_M124_OP_DX940_NOTE  = 1u;
inline constexpr uint32_t MICA_M124_OP_WHVE_OPEN   = 2u;
inline constexpr uint32_t MICA_M124_OP_WHVE_CLOSE  = 3u;
inline constexpr uint32_t MICA_M124_OP_WHVE_NOTE   = 4u;
inline constexpr uint32_t MICA_M124_OP_DRM_OPEN    = 5u;
inline constexpr uint32_t MICA_M124_OP_DRM_CLOSE   = 6u;
inline constexpr uint32_t MICA_M124_OP_DRM_NOTE    = 7u;
inline constexpr uint32_t MICA_M124_OP_DISM_OPEN   = 8u;
inline constexpr uint32_t MICA_M124_OP_DISM_CLOSE  = 9u;
inline constexpr uint32_t MICA_M124_OP_DISM_NOTE   = 10u;

#pragma pack(push, 1)

struct MicaDx940WhveDrmDismOpReq {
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
static_assert(sizeof(MicaDx940WhveDrmDismOpReq) == 256u, "MicaDx940WhveDrmDismOpReq must be 256 bytes");

struct MicaM124Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t dx940Ops;
    uint32_t whveOps;
    uint32_t drmOps;
    uint32_t dismOps;
    uint32_t whveActive;
    uint32_t drmActive;
    uint32_t dismActive;
    uint32_t reclaimedWhve;
    uint32_t reclaimedDrm;
    uint32_t reclaimedDism;
    uint32_t apOpsTotal;
    uint32_t wdk624Calls;
    uint32_t whveOpened;
    uint32_t drmOpened;
    uint32_t dismOpened;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM124Telemetry) == 96u, "MicaM124Telemetry must be 96 bytes");

struct MicaM124WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t pagedLookasideOpsOk;
    uint32_t ifaceRegKeyOk;
    uint32_t targetDevChangeOk;
    uint32_t hardErrorVerifyOk;
    uint32_t lookasideAllocs;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM124WdkAuditReply) == 64u, "MicaM124WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
