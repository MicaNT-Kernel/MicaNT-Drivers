#pragma once
// ============================================================================
// MicaNT: Milestone 114 LANDMARK 170 Known DLLs Shared ABI & LANDMARK 544 WDK!
//   LANDMARK 170 Sovereign Known System32 DLLs:
//     xaudio2_8.dll      (167th), d3dcompiler_43.dll (168th),
//     xinput1_3.dll      (169th), sspicli.dll        (#170 LANDMARK!)
//   185 API-Set v6 Contracts | LANDMARK 544 Unique WDK Exports (540 IAT)
//   Extended 16-Bit Handle Tags: 0xFF1C (XA28) / 0xFF1D (SSPICRED) / 0xFF1E (SSPICTX)
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M114_MAGIC = 0x4D313134u; // 'M114'
inline constexpr uint32_t MICA_IOCTL_DIAG_M114_WDK_AUDIT = 0x00220190u;

// Disjoint Extended 16-Bit Per-PID Handle Tags under 0xFF000000ULL
inline constexpr uint64_t MICA_XA28_HANDLE_TAG     = 0xFF1C0000ULL;
inline constexpr uint64_t MICA_SSPICRED_HANDLE_TAG = 0xFF1D0000ULL;
inline constexpr uint64_t MICA_SSPICTX_HANDLE_TAG  = 0xFF1E0000ULL;

// Op codes for NtXa8D3dc43Xi3SspiOpMica (SSN 0x154)
inline constexpr uint32_t MICA_M114_OP_XA28_OPEN   = 1u;
inline constexpr uint32_t MICA_M114_OP_XA28_CLOSE  = 2u;
inline constexpr uint32_t MICA_M114_OP_XA28_NOTE   = 3u;
inline constexpr uint32_t MICA_M114_OP_D3DC43_NOTE = 4u;
inline constexpr uint32_t MICA_M114_OP_XI3_NOTE    = 5u;
inline constexpr uint32_t MICA_M114_OP_CRED_OPEN   = 6u;
inline constexpr uint32_t MICA_M114_OP_CRED_CLOSE  = 7u;
inline constexpr uint32_t MICA_M114_OP_CTX_OPEN    = 8u;
inline constexpr uint32_t MICA_M114_OP_CTX_CLOSE   = 9u;
inline constexpr uint32_t MICA_M114_OP_SSPI_NOTE   = 10u;

#pragma pack(push, 1)

struct MicaXa8D3dc43Xi3SspiOpReq {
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
static_assert(sizeof(MicaXa8D3dc43Xi3SspiOpReq) == 256u, "MicaXa8D3dc43Xi3SspiOpReq must be 256 bytes");

struct MicaM114Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t xa28Ops;
    uint32_t d3dc43Ops;
    uint32_t xi3Ops;
    uint32_t sspiOps;
    uint32_t xa28HandlesActive;
    uint32_t credHandlesActive;
    uint32_t ctxHandlesActive;
    uint32_t reclaimedXa28;
    uint32_t reclaimedCred;
    uint32_t reclaimedCtx;
    uint32_t apOpsTotal;
    uint32_t wdk544Calls;
    uint32_t xa28Opened;
    uint32_t credOpened;
    uint32_t ctxOpened;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM114Telemetry) == 96u, "MicaM114Telemetry must be 96 bytes");

struct MicaM114WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t legacyPoolMdlOk;
    uint32_t shutdownNotifyOk;
    uint32_t powerIrpOk;
    uint32_t interlockedAddOk;
    uint32_t addResultVal;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM114WdkAuditReply) == 64u, "MicaM114WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
