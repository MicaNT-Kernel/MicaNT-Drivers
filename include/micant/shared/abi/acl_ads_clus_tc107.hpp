#pragma once
// ============================================================================
// MicaNT: Milestone 107 Shared ABI — LANDMARK 142 Known DLLs (140+!) & 488 WDK
//   142 Sovereign Known System32 DLLs:
//     aclui.dll    (139th), activeds.dll (#140 LANDMARK!),
//     clusapi.dll  (141st), traffic.dll  (142nd)
//   157 API-Set v6 Contracts | 488 Unique WDK Exports (484 micadiag.sys IAT)
//   Extended 16-Bit Handle Tags: 0xFF07 (ACLUI) / 0xFF08 (CLUS) / 0xFF09 (TC)
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M107_MAGIC = 0x4D313037u; // 'M107'
inline constexpr uint32_t MICA_IOCTL_DIAG_M107_WDK_AUDIT = 0x00220174u;

// Disjoint Extended 16-Bit Per-PID Handle Tags under 0xFF000000ULL
inline constexpr uint64_t MICA_ACLUI_HANDLE_TAG = 0xFF070000ULL;
inline constexpr uint64_t MICA_CLUS_HANDLE_TAG  = 0xFF080000ULL;
inline constexpr uint64_t MICA_TC_HANDLE_TAG    = 0xFF090000ULL;

// Op codes for NtAclAdsClusTcOpMica (SSN 0x146)
inline constexpr uint32_t MICA_M107_OP_ACL_CREATE_PAGE = 1u;
inline constexpr uint32_t MICA_M107_OP_ACL_CLOSE_PAGE  = 2u;
inline constexpr uint32_t MICA_M107_OP_ACL_EDIT_NOTE   = 3u;
inline constexpr uint32_t MICA_M107_OP_ADS_NOTE        = 4u;
inline constexpr uint32_t MICA_M107_OP_CLUS_OPEN       = 5u;
inline constexpr uint32_t MICA_M107_OP_CLUS_CLOSE      = 6u;
inline constexpr uint32_t MICA_M107_OP_CLUS_NOTE       = 7u;
inline constexpr uint32_t MICA_M107_OP_TC_OPEN         = 8u;
inline constexpr uint32_t MICA_M107_OP_TC_CLOSE        = 9u;
inline constexpr uint32_t MICA_M107_OP_TC_NOTE         = 10u;

#pragma pack(push, 1)

struct MicaAclAdsClusTcOpReq {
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
static_assert(sizeof(MicaAclAdsClusTcOpReq) == 256u, "MicaAclAdsClusTcOpReq must be 256 bytes");

struct MicaM107Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t acluiOps;
    uint32_t activedsOps;
    uint32_t clusapiOps;
    uint32_t trafficOps;
    uint32_t acluiHandlesActive;
    uint32_t clusHandlesActive;
    uint32_t tcHandlesActive;
    uint32_t reclaimedAclui;
    uint32_t reclaimedClus;
    uint32_t reclaimedTc;
    uint32_t apOpsTotal;
    uint32_t wdkMemRandTimeCalls;
    uint32_t aclPagesCreated;
    uint32_t clusObjectsOpened;
    uint32_t tcObjectsOpened;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM107Telemetry) == 96u, "MicaM107Telemetry must be 96 bytes");

struct MicaM107WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t magicDivConvOk;
    uint32_t bytesMemOk;
    uint32_t randOk;
    uint32_t timeIncOk;
    uint32_t timeIncrement100ns;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM107WdkAuditReply) == 64u, "MicaM107WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
