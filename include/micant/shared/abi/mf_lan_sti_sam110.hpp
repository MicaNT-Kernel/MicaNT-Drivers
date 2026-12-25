#pragma once
// ============================================================================
// MicaNT: Milestone 110 Shared ABI — LANDMARK 512 WDK (2^9!) & 154 Known DLLs
//   154 Sovereign Known System32 DLLs:
//     mf.dll       (151st), ntlanman.dll (152nd),
//     sti.dll      (153rd), samlib.dll   (154th)
//   169 API-Set v6 Contracts | LANDMARK 512 Unique WDK Exports (508 IAT)
//   Extended 16-Bit Handle Tags: 0xFF10 (MF) / 0xFF11 (LANMAN) / 0xFF12 (SAM)
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M110_MAGIC = 0x4D313130u; // 'M110'
inline constexpr uint32_t MICA_IOCTL_DIAG_M110_WDK_AUDIT = 0x00220180u;

// Disjoint Extended 16-Bit Per-PID Handle Tags under 0xFF000000ULL
inline constexpr uint64_t MICA_MFSESS_HANDLE_TAG = 0xFF100000ULL;
inline constexpr uint64_t MICA_LANMAN_HANDLE_TAG = 0xFF110000ULL;
inline constexpr uint64_t MICA_SAMLIB_HANDLE_TAG = 0xFF120000ULL;

// Op codes for NtMfLanStiSamOpMica (SSN 0x14C)
inline constexpr uint32_t MICA_M110_OP_MF_OPEN   = 1u;
inline constexpr uint32_t MICA_M110_OP_MF_CLOSE  = 2u;
inline constexpr uint32_t MICA_M110_OP_MF_NOTE   = 3u;
inline constexpr uint32_t MICA_M110_OP_LAN_OPEN  = 4u;
inline constexpr uint32_t MICA_M110_OP_LAN_CLOSE = 5u;
inline constexpr uint32_t MICA_M110_OP_LAN_NOTE  = 6u;
inline constexpr uint32_t MICA_M110_OP_STI_NOTE  = 7u;
inline constexpr uint32_t MICA_M110_OP_SAM_OPEN  = 8u;
inline constexpr uint32_t MICA_M110_OP_SAM_CLOSE = 9u;
inline constexpr uint32_t MICA_M110_OP_SAM_NOTE  = 10u;

#pragma pack(push, 1)

struct MicaMfLanStiSamOpReq {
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
static_assert(sizeof(MicaMfLanStiSamOpReq) == 256u, "MicaMfLanStiSamOpReq must be 256 bytes");

struct MicaM110Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t mfOps;
    uint32_t ntlanmanOps;
    uint32_t stiOps;
    uint32_t samlibOps;
    uint32_t mfHandlesActive;
    uint32_t lanHandlesActive;
    uint32_t samHandlesActive;
    uint32_t reclaimedMf;
    uint32_t reclaimedLan;
    uint32_t reclaimedSam;
    uint32_t apOpsTotal;
    uint32_t wdk512LandmarkCalls;
    uint32_t mfObjectsOpened;
    uint32_t lanEnumsOpened;
    uint32_t samHandlesOpened;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM110Telemetry) == 96u, "MicaM110Telemetry must be 96 bytes");

struct MicaM110WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t suffixInitOk;
    uint32_t strSizesOk;
    uint32_t suiteModeOk;
    uint32_t timeMdlOk;
    uint32_t mdlSizeBytes;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM110WdkAuditReply) == 64u, "MicaM110WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
