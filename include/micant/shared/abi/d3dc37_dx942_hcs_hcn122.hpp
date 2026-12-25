#pragma once
// ============================================================================
// MicaNT: Milestone 122 DOUBLE-CENTURY LANDMARK (#200+ Known DLLs -> 202 DLLs!!)
//   202 Sovereign Known System32 DLLs:
//     d3dcompiler_37.dll (199th), d3dx9_42.dll (#200 DOUBLE-CENTURY!),
//     computecore.dll    (201st), computenetwork.dll (202nd)
//   217 API-Set v6 Contracts | 608 Unique WDK Exports (604 micadiag.sys IAT!)
//   Extended 16-Bit Handle Tags: 0xFF34 (D3DX942) / 0xFF35 (HCS) / 0xFF36 (HCN)
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M122_MAGIC = 0x4D313232u; // 'M122'
inline constexpr uint32_t MICA_IOCTL_DIAG_M122_WDK_AUDIT = 0x002201B0u;

// Disjoint Extended 16-Bit Per-PID Handle Tags under 0xFF000000ULL
inline constexpr uint64_t MICA_D3DX942_HANDLE_TAG = 0xFF340000ULL;
inline constexpr uint64_t MICA_HCS_HANDLE_TAG     = 0xFF350000ULL;
inline constexpr uint64_t MICA_HCN_HANDLE_TAG     = 0xFF360000ULL;

// Op codes for NtD3dc37Dx942HcsHcnOpMica (SSN 0x164)
inline constexpr uint32_t MICA_M122_OP_D3DC37_NOTE  = 1u;
inline constexpr uint32_t MICA_M122_OP_DX942_OPEN   = 2u;
inline constexpr uint32_t MICA_M122_OP_DX942_CLOSE  = 3u;
inline constexpr uint32_t MICA_M122_OP_DX942_NOTE   = 4u;
inline constexpr uint32_t MICA_M122_OP_HCS_OPEN     = 5u;
inline constexpr uint32_t MICA_M122_OP_HCS_CLOSE    = 6u;
inline constexpr uint32_t MICA_M122_OP_HCS_NOTE     = 7u;
inline constexpr uint32_t MICA_M122_OP_HCN_OPEN     = 8u;
inline constexpr uint32_t MICA_M122_OP_HCN_CLOSE    = 9u;
inline constexpr uint32_t MICA_M122_OP_HCN_NOTE     = 10u;

#pragma pack(push, 1)

struct MicaDmaAdapter {
    uint32_t magic;       // 0x444D4132 ('DMA2')
    uint32_t version;     // 3
    uint32_t maxMapRegs;  // 16
    uint32_t activeRegs;
    uint32_t channelBusy;
    uint32_t flushCount;
    uint64_t lastMappedPa;
    uint32_t lastMappedLen;
    uint32_t reserved;
};
static_assert(sizeof(MicaDmaAdapter) == 40u, "MicaDmaAdapter must be 40 bytes");

struct MicaBootDiskInfo {
    uint64_t bootPartitionOffset;
    uint64_t systemPartitionOffset;
    uint32_t bootDeviceSignature;
    uint32_t systemDeviceSignature;
};
static_assert(sizeof(MicaBootDiskInfo) == 24u, "MicaBootDiskInfo must be 24 bytes");

struct MicaD3dc37Dx942HcsHcnOpReq {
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
static_assert(sizeof(MicaD3dc37Dx942HcsHcnOpReq) == 256u, "MicaD3dc37Dx942HcsHcnOpReq must be 256 bytes");

struct MicaM122Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t d3dc37Ops;
    uint32_t dx942Ops;
    uint32_t hcsOps;
    uint32_t hcnOps;
    uint32_t dx942Active;
    uint32_t hcsActive;
    uint32_t hcnActive;
    uint32_t reclaimedDx942;
    uint32_t reclaimedHcs;
    uint32_t reclaimedHcn;
    uint32_t apOpsTotal;
    uint32_t wdk608Calls;
    uint32_t dx942Opened;
    uint32_t hcsOpened;
    uint32_t hcnOpened;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM122Telemetry) == 96u, "MicaM122Telemetry must be 96 bytes");

struct MicaM122WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t dmaAdapterOk;
    uint32_t dmaTransferFlushOk;
    uint32_t bootDiskOk;
    uint32_t driverExtOk;
    uint32_t bootDiskSig;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM122WdkAuditReply) == 64u, "MicaM122WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
