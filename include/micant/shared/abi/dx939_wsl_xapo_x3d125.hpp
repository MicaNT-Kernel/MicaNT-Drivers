#pragma once
// ============================================================================
// MicaNT: Milestone 125 (214 Sovereign Known System32 DLLs!)
//   d3dx9_39.dll (211th), wslapi.dll (212th),
//   xapofx1_5.dll (213th), x3daudio1_7.dll (214th)
//   229 API-Set v6 Contracts | 632 Unique WDK Exports (628 micadiag.sys IAT!)
//   Extended 16-Bit Handle Tags: 0xFF3D (DX939) / 0xFF3E (WSL) / 0xFF3F (XAPOFX)
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M125_MAGIC = 0x4D313235u; // 'M125'
inline constexpr uint32_t MICA_IOCTL_DIAG_M125_WDK_AUDIT = 0x002201BCu;

// Disjoint Extended 16-Bit Per-PID Handle Tags under 0xFF000000ULL
inline constexpr uint64_t MICA_D3DX939_HANDLE_TAG = 0xFF3D0000ULL;
inline constexpr uint64_t MICA_WSL_HANDLE_TAG     = 0xFF3E0000ULL;
inline constexpr uint64_t MICA_XAPOFX_HANDLE_TAG  = 0xFF3F0000ULL;

// Op codes for NtDx939WslXapoX3dOpMica (SSN 0x16A)
inline constexpr uint32_t MICA_M125_OP_DX939_OPEN  = 1u;
inline constexpr uint32_t MICA_M125_OP_DX939_CLOSE = 2u;
inline constexpr uint32_t MICA_M125_OP_DX939_NOTE  = 3u;
inline constexpr uint32_t MICA_M125_OP_WSL_OPEN    = 4u;
inline constexpr uint32_t MICA_M125_OP_WSL_CLOSE   = 5u;
inline constexpr uint32_t MICA_M125_OP_WSL_NOTE    = 6u;
inline constexpr uint32_t MICA_M125_OP_XAPO_OPEN   = 7u;
inline constexpr uint32_t MICA_M125_OP_XAPO_CLOSE  = 8u;
inline constexpr uint32_t MICA_M125_OP_XAPO_NOTE   = 9u;
inline constexpr uint32_t MICA_M125_OP_X3D_NOTE    = 10u;

#pragma pack(push, 1)

struct MicaDx939WslXapoX3dOpReq {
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
static_assert(sizeof(MicaDx939WslXapoX3dOpReq) == 256u, "MicaDx939WslXapoX3dOpReq must be 256 bytes");

struct MicaM125Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t dx939Ops;
    uint32_t wslOps;
    uint32_t xapoOps;
    uint32_t x3dOps;
    uint32_t dx939Active;
    uint32_t wslActive;
    uint32_t xapoActive;
    uint32_t reclaimedDx939;
    uint32_t reclaimedWsl;
    uint32_t reclaimedXapo;
    uint32_t apOpsTotal;
    uint32_t wdk632Calls;
    uint32_t dx939Opened;
    uint32_t wslOpened;
    uint32_t xapoOpened;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM125Telemetry) == 96u, "MicaM125Telemetry must be 96 bytes");

struct MicaM125WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t userInducedOk;
    uint32_t reservedMappingOk;
    uint32_t mdlUtilOk;
    uint32_t mdlProtectOk;
    uint32_t reservedVaNonZero;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM125WdkAuditReply) == 64u, "MicaM125WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
