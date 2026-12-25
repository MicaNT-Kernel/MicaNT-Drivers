#pragma once
// ============================================================================
// MicaNT: Milestone 126 (218 Sovereign Known System32 DLLs!)
//   d3dx9_38.dll (215th), mfplay.dll (216th),
//   bcryptprimitives.dll (217th), xinputuap.dll (218th)
//   233 API-Set v6 Contracts | 640 Unique WDK Exports (636 micadiag.sys IAT!)
//   Extended 16-Bit Handle Tags: 0xFF40 (DX938) / 0xFF41 (MFPLAY) / 0xFF42 (BCPRIM)
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M126_MAGIC = 0x4D313236u; // 'M126'
inline constexpr uint32_t MICA_IOCTL_DIAG_M126_WDK_AUDIT = 0x002201C0u;

// Disjoint Extended 16-Bit Per-PID Handle Tags under 0xFF000000ULL
inline constexpr uint64_t MICA_D3DX938_HANDLE_TAG = 0xFF400000ULL;
inline constexpr uint64_t MICA_MFPLAY_HANDLE_TAG  = 0xFF410000ULL;
inline constexpr uint64_t MICA_BCPRIM_HANDLE_TAG  = 0xFF420000ULL;

// Op codes for NtDx938MfpBcprimXiuapOpMica (SSN 0x16C)
inline constexpr uint32_t MICA_M126_OP_DX938_OPEN   = 1u;
inline constexpr uint32_t MICA_M126_OP_DX938_CLOSE  = 2u;
inline constexpr uint32_t MICA_M126_OP_DX938_NOTE   = 3u;
inline constexpr uint32_t MICA_M126_OP_MFP_OPEN     = 4u;
inline constexpr uint32_t MICA_M126_OP_MFP_CLOSE    = 5u;
inline constexpr uint32_t MICA_M126_OP_MFP_NOTE     = 6u;
inline constexpr uint32_t MICA_M126_OP_BCPRIM_OPEN  = 7u;
inline constexpr uint32_t MICA_M126_OP_BCPRIM_CLOSE = 8u;
inline constexpr uint32_t MICA_M126_OP_BCPRIM_NOTE  = 9u;
inline constexpr uint32_t MICA_M126_OP_XIUAP_NOTE   = 10u;

#pragma pack(push, 1)

struct MicaDx938MfpBcprimXiuapOpReq {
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
static_assert(sizeof(MicaDx938MfpBcprimXiuapOpReq) == 256u, "MicaDx938MfpBcprimXiuapOpReq must be 256 bytes");

struct MicaM126Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t dx938Ops;
    uint32_t mfpOps;
    uint32_t bcprimOps;
    uint32_t xiuapOps;
    uint32_t dx938Active;
    uint32_t mfpActive;
    uint32_t bcprimActive;
    uint32_t reclaimedDx938;
    uint32_t reclaimedMfp;
    uint32_t reclaimedBcprim;
    uint32_t apOpsTotal;
    uint32_t wdk640Calls;
    uint32_t dx938Opened;
    uint32_t mfpOpened;
    uint32_t bcprimOpened;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM126Telemetry) == 96u, "MicaM126Telemetry must be 96 bytes");

struct MicaM126WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t hardErrorOk;
    uint32_t psSessionOk;
    uint32_t psWow64PebOk;
    uint32_t psThreadProcOk;
    uint32_t sessionIdOut;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM126WdkAuditReply) == 64u, "MicaM126WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
