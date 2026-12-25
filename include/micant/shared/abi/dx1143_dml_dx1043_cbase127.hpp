#pragma once
// ============================================================================
// MicaNT: Milestone 127 LANDMARK (#220+ -> 222 Sovereign Known System32 DLLs!!)
//   d3dx11_43.dll (219th), directml.dll (#220 LANDMARK!),
//   d3dx10_43.dll (221st), cryptbase.dll (222nd)
//   237 API-Set v6 Contracts | 648 Unique WDK Exports (644 micadiag.sys IAT!)
//   Extended 16-Bit Handle Tags: 0xFF43 (DX1143) / 0xFF44 (DIRECTML) / 0xFF45 (DX1043)
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M127_MAGIC = 0x4D313237u; // 'M127'
inline constexpr uint32_t MICA_IOCTL_DIAG_M127_WDK_AUDIT = 0x002201C4u;

// Disjoint Extended 16-Bit Per-PID Handle Tags under 0xFF000000ULL
inline constexpr uint64_t MICA_D3DX1143_HANDLE_TAG = 0xFF430000ULL;
inline constexpr uint64_t MICA_DIRECTML_HANDLE_TAG = 0xFF440000ULL;
inline constexpr uint64_t MICA_D3DX1043_HANDLE_TAG = 0xFF450000ULL;

// Op codes for NtDx1143DmlDx1043CbaseOpMica (SSN 0x16E)
inline constexpr uint32_t MICA_M127_OP_DX1143_OPEN  = 1u;
inline constexpr uint32_t MICA_M127_OP_DX1143_CLOSE = 2u;
inline constexpr uint32_t MICA_M127_OP_DX1143_NOTE  = 3u;
inline constexpr uint32_t MICA_M127_OP_DML_OPEN     = 4u;
inline constexpr uint32_t MICA_M127_OP_DML_CLOSE    = 5u;
inline constexpr uint32_t MICA_M127_OP_DML_NOTE     = 6u;
inline constexpr uint32_t MICA_M127_OP_DX1043_OPEN  = 7u;
inline constexpr uint32_t MICA_M127_OP_DX1043_CLOSE = 8u;
inline constexpr uint32_t MICA_M127_OP_DX1043_NOTE  = 9u;
inline constexpr uint32_t MICA_M127_OP_CBASE_NOTE   = 10u;

#pragma pack(push, 1)

struct MicaDx1143DmlDx1043CbaseOpReq {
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
static_assert(sizeof(MicaDx1143DmlDx1043CbaseOpReq) == 256u, "MicaDx1143DmlDx1043CbaseOpReq must be 256 bytes");

struct MicaM127Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t dx1143Ops;
    uint32_t dmlOps;
    uint32_t dx1043Ops;
    uint32_t cbaseOps;
    uint32_t dx1143Active;
    uint32_t dmlActive;
    uint32_t dx1043Active;
    uint32_t reclaimedDx1143;
    uint32_t reclaimedDml;
    uint32_t reclaimedDx1043;
    uint32_t apOpsTotal;
    uint32_t wdk648Calls;
    uint32_t dx1143Opened;
    uint32_t dmlOpened;
    uint32_t dx1043Opened;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM127Telemetry) == 96u, "MicaM127Telemetry must be 96 bytes");

struct MicaM127WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t psInheritedAndCurOk;
    uint32_t psCreateTimeOk;
    uint32_t psDebugAndSecBaseOk;
    uint32_t psExitStatusOk;
    uint32_t createTimeLow;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM127WdkAuditReply) == 64u, "MicaM127WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
