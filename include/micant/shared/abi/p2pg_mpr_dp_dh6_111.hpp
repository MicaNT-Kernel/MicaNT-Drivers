#pragma once
// ============================================================================
// MicaNT: Milestone 111 Shared ABI — 158 Known DLLs & LANDMARK 520 WDK!
//   158 Sovereign Known System32 DLLs:
//     p2pgraph.dll (155th), mprapi.dll    (156th),
//     dpapi.dll    (157th), dhcpcsvc6.dll (158th)
//   173 API-Set v6 Contracts | LANDMARK 520 Unique WDK Exports (516 IAT)
//   Extended 16-Bit Handle Tags: 0xFF13 (P2PG) / 0xFF14 (MPRADM) / 0xFF15 (MPRCFG)
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M111_MAGIC = 0x4D313131u; // 'M111'
inline constexpr uint32_t MICA_IOCTL_DIAG_M111_WDK_AUDIT = 0x00220184u;

// Disjoint Extended 16-Bit Per-PID Handle Tags under 0xFF000000ULL
inline constexpr uint64_t MICA_P2PGRAPH_HANDLE_TAG = 0xFF130000ULL;
inline constexpr uint64_t MICA_MPRADM_HANDLE_TAG   = 0xFF140000ULL;
inline constexpr uint64_t MICA_MPRCFG_HANDLE_TAG   = 0xFF150000ULL;

// Op codes for NtP2pgMprDpDh6OpMica (SSN 0x14E)
inline constexpr uint32_t MICA_M111_OP_P2PG_OPEN   = 1u;
inline constexpr uint32_t MICA_M111_OP_P2PG_CLOSE  = 2u;
inline constexpr uint32_t MICA_M111_OP_P2PG_NOTE   = 3u;
inline constexpr uint32_t MICA_M111_OP_MPRA_OPEN   = 4u;
inline constexpr uint32_t MICA_M111_OP_MPRA_CLOSE  = 5u;
inline constexpr uint32_t MICA_M111_OP_MPRC_OPEN   = 6u;
inline constexpr uint32_t MICA_M111_OP_MPRC_CLOSE  = 7u;
inline constexpr uint32_t MICA_M111_OP_MPR_NOTE    = 8u;
inline constexpr uint32_t MICA_M111_OP_DPAPI_NOTE  = 9u;
inline constexpr uint32_t MICA_M111_OP_DHCP6_NOTE  = 10u;

#pragma pack(push, 1)

struct MicaP2pgMprDpDh6OpReq {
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
static_assert(sizeof(MicaP2pgMprDpDh6OpReq) == 256u, "MicaP2pgMprDpDh6OpReq must be 256 bytes");

struct MicaM111Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t p2pgOps;
    uint32_t mprapiOps;
    uint32_t dpapiOps;
    uint32_t dhcp6Ops;
    uint32_t p2pgHandlesActive;
    uint32_t mpraHandlesActive;
    uint32_t mprcHandlesActive;
    uint32_t reclaimedP2pg;
    uint32_t reclaimedMpra;
    uint32_t reclaimedMprc;
    uint32_t apOpsTotal;
    uint32_t wdk520Calls;
    uint32_t p2pgOpened;
    uint32_t mpraOpened;
    uint32_t mprcOpened;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM111Telemetry) == 96u, "MicaM111Telemetry must be 96 bytes");

struct MicaM111WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t gen83OemOk;
    uint32_t oemSizesOk;
    uint32_t runtimeThrOk;
    uint32_t mdlGettersOk;
    uint32_t mdlByteCount;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM111WdkAuditReply) == 64u, "MicaM111WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
