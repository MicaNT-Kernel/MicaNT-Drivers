#pragma once
// ============================================================================
// MicaNT: Milestone 116 Shared ABI & LANDMARK 560 WDK!
//   178 Sovereign Known System32 DLLs:
//     d3dxof.dll         (175th), cryptsp.dll        (176th),
//     d3dcompiler_46.dll (177th), xinput1_2.dll      (178th)
//   193 API-Set v6 Contracts | LANDMARK 560 Unique WDK Exports (556 IAT)
//   Extended 16-Bit Handle Tags: 0xFF22 (D3DXOF) / 0xFF23 (CRYPTSP) / 0xFF24 (CRYPTHASH)
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M116_MAGIC = 0x4D313136u; // 'M116'
inline constexpr uint32_t MICA_IOCTL_DIAG_M116_WDK_AUDIT = 0x00220198u;

// Disjoint Extended 16-Bit Per-PID Handle Tags under 0xFF000000ULL
inline constexpr uint64_t MICA_D3DXOF_HANDLE_TAG    = 0xFF220000ULL;
inline constexpr uint64_t MICA_CRYPTSP_HANDLE_TAG   = 0xFF230000ULL;
inline constexpr uint64_t MICA_CRYPTHASH_HANDLE_TAG = 0xFF240000ULL;

// Op codes for NtDxofCspD3dc46Xi2OpMica (SSN 0x158)
inline constexpr uint32_t MICA_M116_OP_DXOF_OPEN   = 1u;
inline constexpr uint32_t MICA_M116_OP_DXOF_CLOSE  = 2u;
inline constexpr uint32_t MICA_M116_OP_DXOF_NOTE   = 3u;
inline constexpr uint32_t MICA_M116_OP_CSP_OPEN    = 4u;
inline constexpr uint32_t MICA_M116_OP_CSP_CLOSE   = 5u;
inline constexpr uint32_t MICA_M116_OP_HASH_OPEN   = 6u;
inline constexpr uint32_t MICA_M116_OP_HASH_CLOSE  = 7u;
inline constexpr uint32_t MICA_M116_OP_CSP_NOTE    = 8u;
inline constexpr uint32_t MICA_M116_OP_D3DC46_NOTE = 9u;
inline constexpr uint32_t MICA_M116_OP_XI2_NOTE    = 10u;

#pragma pack(push, 1)

struct MicaDxofCspD3dc46Xi2OpReq {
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
static_assert(sizeof(MicaDxofCspD3dc46Xi2OpReq) == 256u, "MicaDxofCspD3dc46Xi2OpReq must be 256 bytes");

struct MicaM116Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t dxofOps;
    uint32_t cspOps;
    uint32_t d3dc46Ops;
    uint32_t xi2Ops;
    uint32_t dxofHandlesActive;
    uint32_t cspHandlesActive;
    uint32_t hashHandlesActive;
    uint32_t reclaimedDxof;
    uint32_t reclaimedCsp;
    uint32_t reclaimedHash;
    uint32_t apOpsTotal;
    uint32_t wdk560Calls;
    uint32_t dxofOpened;
    uint32_t cspOpened;
    uint32_t hashOpened;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM116Telemetry) == 96u, "MicaM116Telemetry must be 96 bytes");

struct MicaM116WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t mdlPartialReuseOk;
    uint32_t attachCompOk;
    uint32_t workItemExOk;
    uint32_t dispStateOk;
    uint32_t workItemVal;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM116WdkAuditReply) == 64u, "MicaM116WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
