#pragma once
// ============================================================================
// MicaNT: Milestone 121 MEGA LANDMARK (#600 UNIQUE WDK EXPORTS!! | 198 DLLs!)
//   198 Sovereign Known System32 DLLs:
//     d3dcompiler_38.dll (195th), d3dx9_43.dll (196th),
//     pstorec.dll        (197th), msftedit.dll (198th)
//   213 API-Set v6 Contracts | MEGA LANDMARK 600 Unique WDK Exports (596 IAT!)
//   Extended 16-Bit Handle Tags: 0xFF31 (D3DX9) / 0xFF32 (PSTORE) / 0xFF33 (MSFTED)
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M121_MAGIC = 0x4D313231u; // 'M121'
inline constexpr uint32_t MICA_IOCTL_DIAG_M121_WDK_AUDIT = 0x002201ACu;

// Disjoint Extended 16-Bit Per-PID Handle Tags under 0xFF000000ULL
inline constexpr uint64_t MICA_D3DX9_HANDLE_TAG  = 0xFF310000ULL;
inline constexpr uint64_t MICA_PSTORE_HANDLE_TAG = 0xFF320000ULL;
inline constexpr uint64_t MICA_MSFTED_HANDLE_TAG = 0xFF330000ULL;

// Op codes for NtD3dc38D3dx9PstMsftOpMica (SSN 0x162)
inline constexpr uint32_t MICA_M121_OP_D3DC38_NOTE = 1u;
inline constexpr uint32_t MICA_M121_OP_D3DX9_OPEN  = 2u;
inline constexpr uint32_t MICA_M121_OP_D3DX9_CLOSE = 3u;
inline constexpr uint32_t MICA_M121_OP_D3DX9_NOTE  = 4u;
inline constexpr uint32_t MICA_M121_OP_PSTORE_OPEN = 5u;
inline constexpr uint32_t MICA_M121_OP_PSTORE_CLOSE= 6u;
inline constexpr uint32_t MICA_M121_OP_PSTORE_NOTE = 7u;
inline constexpr uint32_t MICA_M121_OP_MSFTED_OPEN = 8u;
inline constexpr uint32_t MICA_M121_OP_MSFTED_CLOSE= 9u;
inline constexpr uint32_t MICA_M121_OP_MSFTED_NOTE = 10u;

#pragma pack(push, 1)

struct MicaShareAccess {
    uint32_t openCount;
    uint32_t readers;
    uint32_t writers;
    uint32_t deleters;
    uint32_t sharedRead;
    uint32_t sharedWrite;
    uint32_t sharedDelete;
    uint32_t reserved;
};
static_assert(sizeof(MicaShareAccess) == 32u, "MicaShareAccess must be 32 bytes");

struct MicaD3dc38D3dx9PstMsftOpReq {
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
static_assert(sizeof(MicaD3dc38D3dx9PstMsftOpReq) == 256u, "MicaD3dc38D3dx9PstMsftOpReq must be 256 bytes");

struct MicaM121Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t d3dc38Ops;
    uint32_t d3dx9Ops;
    uint32_t pstoreOps;
    uint32_t msftedOps;
    uint32_t d3dx9Active;
    uint32_t pstoreActive;
    uint32_t msftedActive;
    uint32_t reclaimedD3dx9;
    uint32_t reclaimedPstore;
    uint32_t reclaimedMsfted;
    uint32_t apOpsTotal;
    uint32_t wdk600Calls;
    uint32_t d3dx9Opened;
    uint32_t pstoreOpened;
    uint32_t msftedOpened;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM121Telemetry) == 96u, "MicaM121Telemetry must be 96 bytes");

struct MicaM121WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t spinTryTestOk;
    uint32_t tickAndMapExOk;
    uint32_t shareAccessOk;
    uint32_t shareViolationOk;
    uint32_t tickCountLo;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM121WdkAuditReply) == 64u, "MicaM121WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
