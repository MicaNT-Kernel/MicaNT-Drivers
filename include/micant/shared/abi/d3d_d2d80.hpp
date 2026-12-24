#pragma once
/**
 * @file d3d_d2d80.hpp
 * @brief Clean-Room Windows NT x64 Sovereign d3d11.dll (39th Known DLL) &
 *        d2d1.dll (40th Known DLL — Landmark 40 Known System32 DLLs) Ring-0
 *        WDDM GPU Device / D2D RenderTarget Executive & 272-Export WDK ABI
 *        (Milestone 80).
 *
 * 100% self-contained (<cstdint> & <cstddef> only) for zero-drift sharing across
 * ntoskrnl.exe, micadiag.sys, ntdll.dll, kernel32.dll, d3d11.dll, d2d1.dll,
 * and standalone MicaNT-Drivers (-ffreestanding -Wall -Wextra -Wpedantic -Werror).
 */

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_D3D_D2D80_MAGIC               = 0x44333830u; // 'D380'
inline constexpr uint32_t MICA_IOCTL_DIAG_D3DD2D80_WDK_AUDIT = 0x00220108u;

// Disjoint per-PID Ring-0 Handle Tags (0x70 & 0x72 — unused by all prior tags 0x64..0x6E)
inline constexpr uint64_t MICA_D3D11_DEV_HANDLE_TAG          = 0x70000000ULL;
inline constexpr uint64_t MICA_D2D1_RT_HANDLE_TAG            = 0x72000000ULL;

// Ring-0 NtD3dD2dOpMica (SSN 0x110) operation codes
inline constexpr uint32_t MICA_G80_OP_D3D11_DEV_CREATE  = 1u;
inline constexpr uint32_t MICA_G80_OP_D3D11_DEV_DESTROY = 2u;
inline constexpr uint32_t MICA_G80_OP_D3D11_RES_ALLOC   = 3u;
inline constexpr uint32_t MICA_G80_OP_D3D11_CMD_CLEAR   = 4u;
inline constexpr uint32_t MICA_G80_OP_D3D11_CMD_DRAW    = 5u;
inline constexpr uint32_t MICA_G80_OP_D3D11_CMD_FLUSH   = 6u;
inline constexpr uint32_t MICA_G80_OP_D3D11_DEV_QUERY   = 7u;
inline constexpr uint32_t MICA_G80_OP_D2D1_RT_CREATE    = 8u;
inline constexpr uint32_t MICA_G80_OP_D2D1_RT_DESTROY   = 9u;
inline constexpr uint32_t MICA_G80_OP_D2D1_RT_RESIZE    = 10u;
inline constexpr uint32_t MICA_G80_OP_D2D1_RT_ENDDRAW   = 11u;
inline constexpr uint32_t MICA_G80_OP_D2D1_RT_QUERY     = 12u;

#pragma pack(push, 1)

struct MicaD3d11DevInfo {
    uint64_t devHandle;
    uint32_t featureLevel;
    uint32_t creationFlags;
    uint32_t resAllocs;
    uint32_t resBytes;
    uint32_t clearCalls;
    uint32_t drawCalls;
    uint32_t verticesSubmitted;
    uint32_t flushCalls;
    uint32_t lastRtCrc32;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaD3d11DevInfo) == 64, "MicaD3d11DevInfo must be 64 bytes");

struct MicaD2d1RtInfo {
    uint64_t rtHandle;
    uint64_t hwnd;
    uint32_t width;
    uint32_t height;
    uint32_t dpiX100;
    uint32_t dpiY100;
    uint32_t endDrawCalls;
    uint32_t drawPrimitives;
    uint32_t lastRtCrc32;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaD2d1RtInfo) == 64, "MicaD2d1RtInfo must be 64 bytes");

struct MicaD3dD2dOpReq {
    uint32_t op;
    uint32_t status;
    uint64_t handle;
    uint64_t hwnd;
    uint64_t outBufVa;
    uint32_t outBufBytes;
    uint32_t param1;
    uint32_t param2;
    uint32_t param3;
    uint32_t param4;
    uint32_t param5;
    uint32_t crc32;
    uint32_t reserved[49];
};
static_assert(sizeof(MicaD3dD2dOpReq) == 256, "MicaD3dD2dOpReq must be 256 bytes");

struct MicaD3dD2d80Telemetry {
    uint32_t magic;                   // MICA_D3D_D2D80_MAGIC ('D380')
    uint32_t d3dDevsOpened;
    uint32_t d3dDevsActive;
    uint32_t d3dDevsAutoReclaimed;
    uint32_t d3dResAllocsTotal;
    uint32_t d3dClearsTotal;
    uint32_t d3dDrawsTotal;
    uint32_t d3dFlushesTotal;
    uint32_t d2dRtsOpened;
    uint32_t d2dRtsActive;
    uint32_t d2dRtsAutoReclaimed;
    uint32_t d2dEndDrawsTotal;
    uint32_t d2dPrimitivesTotal;
    uint32_t apD3dD2dCalls;
    uint32_t wdkD3dD2dCalls;
    uint32_t wdkExportCount;          // 272
    uint32_t knownDllCount;           // 40
    uint32_t apiSetContractCount;     // 54
    uint32_t lastD3dCrc32;
    uint32_t lastD2dCrc32;
    uint32_t reserved[4];
};
static_assert(sizeof(MicaD3dD2d80Telemetry) == 96, "MicaD3dD2d80Telemetry must be 96 bytes");

struct MicaD3dD2d80WdkAuditReply {
    uint32_t magic;                   // MICA_D3D_D2D80_MAGIC ('D380')
    uint32_t wdkTotalExports;         // 272
    uint32_t prefixOk;
    uint32_t caseCharOk;
    uint32_t downcaseStrOk;
    uint32_t strToIntDecVal;
    uint32_t strToIntHexVal;
    uint32_t intToStrOk;
    uint32_t fillAndCmpUlongOk;
    uint32_t cmpMismatchOff;
    uint32_t reserved[6];
};
static_assert(sizeof(MicaD3dD2d80WdkAuditReply) == 64, "MicaD3dD2d80WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
