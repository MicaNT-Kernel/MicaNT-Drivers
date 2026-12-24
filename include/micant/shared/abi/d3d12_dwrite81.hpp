#pragma once
/**
 * @file d3d12_dwrite81.hpp
 * @brief Clean-Room Windows NT x64 Sovereign dwrite.dll (41st Known DLL) &
 *        d3d12.dll (42nd Known DLL) Ring-0 Explicit Command-Queue/Fence &
 *        Typography Executive + 280-Export Unique WDK ABI (Milestone 81).
 *
 * 100% self-contained (<cstdint> & <cstddef> only) for zero-drift sharing across
 * ntoskrnl.exe, micadiag.sys, ntdll.dll, kernel32.dll, dwrite.dll, d3d12.dll,
 * and standalone MicaNT-Drivers (-ffreestanding -Wall -Wextra -Wpedantic -Werror).
 */

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_D3D12_DWRITE81_MAGIC          = 0x44313831u; // 'D181'
inline constexpr uint32_t MICA_IOCTL_DIAG_D3D12DW81_WDK_AUDIT = 0x0022010Cu;

// Disjoint per-PID Ring-0 Handle Tags (0x74 & 0x76 — unused by all prior tags 0x64..0x72)
inline constexpr uint64_t MICA_D3D12_DEV_HANDLE_TAG          = 0x74000000ULL;
inline constexpr uint64_t MICA_D3D12_FENCE_HANDLE_TAG        = 0x76000000ULL;

// Ring-0 NtD3d12DWriteOpMica (SSN 0x112) operation codes
inline constexpr uint32_t MICA_G81_OP_D3D12_DEV_CREATE    = 1u;
inline constexpr uint32_t MICA_G81_OP_D3D12_DEV_DESTROY   = 2u;
inline constexpr uint32_t MICA_G81_OP_D3D12_ALLOC_GPU_VA  = 3u;
inline constexpr uint32_t MICA_G81_OP_D3D12_EXEC_CMDLISTS = 4u;
inline constexpr uint32_t MICA_G81_OP_D3D12_DEV_QUERY     = 5u;
inline constexpr uint32_t MICA_G81_OP_D3D12_FENCE_CREATE  = 6u;
inline constexpr uint32_t MICA_G81_OP_D3D12_FENCE_DESTROY = 7u;
inline constexpr uint32_t MICA_G81_OP_D3D12_FENCE_SIGNAL  = 8u;
inline constexpr uint32_t MICA_G81_OP_D3D12_FENCE_QUERY   = 9u;
inline constexpr uint32_t MICA_G81_OP_DWRITE_LAYOUT_NOTE  = 10u;

#pragma pack(push, 1)

struct MicaD3d12DevInfo {
    uint64_t devHandle;
    uint32_t featureLevel;
    uint32_t cmdListsExecuted;
    uint32_t drawCalls;
    uint32_t clearCalls;
    uint32_t barriersSubmitted;
    uint32_t gpuResAllocs;
    uint32_t gpuResBytes;
    uint32_t lastRtCrc32;
    uint32_t reserved[6];
};
static_assert(sizeof(MicaD3d12DevInfo) == 64, "MicaD3d12DevInfo must be 64 bytes");

struct MicaD3d12DWriteOpReq {
    uint32_t op;
    uint32_t status;
    uint64_t handle;
    uint64_t val64;
    uint64_t outBufVa;
    uint32_t outBufBytes;
    uint32_t param1;
    uint32_t param2;
    uint32_t param3;
    uint32_t param4;
    uint32_t crc32;
    uint32_t reserved[50];
};
static_assert(sizeof(MicaD3d12DWriteOpReq) == 256, "MicaD3d12DWriteOpReq must be 256 bytes");

struct MicaD3d12DWrite81Telemetry {
    uint32_t magic;                      // MICA_D3D12_DWRITE81_MAGIC ('D181')
    uint32_t d3d12DevsOpened;
    uint32_t d3d12DevsActive;
    uint32_t d3d12DevsAutoReclaimed;
    uint32_t d3d12FencesOpened;
    uint32_t d3d12FencesActive;
    uint32_t d3d12FencesAutoReclaimed;
    uint32_t d3d12CmdListsExecTotal;
    uint32_t d3d12FenceSignalsTotal;
    uint32_t d3d12DrawsTotal;
    uint32_t dwriteLayoutsTotal;
    uint32_t dwriteGlyphsTotal;
    uint32_t apD3d12DwCalls;
    uint32_t wdkD3d12DwCalls;
    uint32_t wdkExportCount;             // 280
    uint32_t knownDllCount;              // 42
    uint32_t apiSetContractCount;        // 56
    uint32_t lastD3d12Crc32;
    uint32_t reserved[6];
};
static_assert(sizeof(MicaD3d12DWrite81Telemetry) == 96, "MicaD3d12DWrite81Telemetry must be 96 bytes");

struct MicaD3d12DWrite81WdkAuditReply {
    uint32_t magic;                      // MICA_D3D12_DWRITE81_MAGIC ('D181')
    uint32_t wdkTotalExports;            // 280
    uint32_t crc32Observed;              // 0xCBF43926 ("123456789")
    uint32_t upperCharOk;
    uint32_t strEqCmpOk;
    uint32_t strCopyUpperOk;
    uint32_t strPrefixOk;
    uint32_t int64UniHexOk;
    uint32_t int64UniDecOk;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaD3d12DWrite81WdkAuditReply) == 64, "MicaD3d12DWrite81WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
