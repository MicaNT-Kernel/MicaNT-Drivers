#pragma once
// ============================================================================
// MicaNT: Canonical Milestone 95 Shared ABI — 94 Sovereign Known System32 DLLs
// (msacm32.dll 91st, glu32.dll 92nd, d3d10.dll 93rd, clfsw32.dll 94th),
// 109 API-Set v6 Contracts & Landmark 392-Export WDK (RTL_ATOM_TABLE)!
// (include/micant/shared/abi/acm_glu_d3d10_clfs95.hpp)
//
// Zero host STL dependencies. Shared cleanly across ntoskrnl.exe, .sys drivers,
// System32 Known DLLs, and Ring-3 tests.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M95_MAGIC                = 0x4D393530u; // 'M950'
inline constexpr uint32_t MICA_IOCTL_DIAG_M95_WDK_AUDIT = 0x00220144u;

// Disjoint per-PID kernel handle tags (zero collision with M32..M94 tags 0x10..0xC2)
inline constexpr uint64_t MICA_ACM_HANDLE_TAG   = 0xC4000000ULL;
inline constexpr uint64_t MICA_D3D10_HANDLE_TAG = 0xC6000000ULL;
inline constexpr uint64_t MICA_CLFS_HANDLE_TAG  = 0xC8000000ULL;

// SSN 0x12E: NtAcmGluD3d10ClfsOpMica operation codes
inline constexpr uint32_t MICA_M95_OP_ACM_OPEN_STREAM      = 1u;
inline constexpr uint32_t MICA_M95_OP_ACM_CLOSE_STREAM     = 2u;
inline constexpr uint32_t MICA_M95_OP_ACM_CONVERT          = 3u;
inline constexpr uint32_t MICA_M95_OP_GLU_NOTE_PROJECT     = 4u;
inline constexpr uint32_t MICA_M95_OP_D3D10_CREATE_DEV     = 5u;
inline constexpr uint32_t MICA_M95_OP_D3D10_CLOSE_DEV      = 6u;
inline constexpr uint32_t MICA_M95_OP_D3D10_NOTE_DRAW      = 7u;
inline constexpr uint32_t MICA_M95_OP_CLFS_CREATE_LOG      = 8u;
inline constexpr uint32_t MICA_M95_OP_CLFS_ADD_CONTAINER   = 9u;
inline constexpr uint32_t MICA_M95_OP_CLFS_CREATE_MARSHAL  = 10u;
inline constexpr uint32_t MICA_M95_OP_CLFS_DELETE_MARSHAL  = 11u;
inline constexpr uint32_t MICA_M95_OP_CLFS_APPEND_LOG      = 12u;
inline constexpr uint32_t MICA_M95_OP_CLFS_CLOSE_HANDLE    = 13u;

struct MicaAcmGluD3d10ClfsOpReq {
    uint32_t op;
    uint32_t status;
    uint64_t handle;
    uint64_t handle2;
    uint32_t param1;
    uint32_t param2;
    uint32_t outVal1;
    uint32_t outVal2;
    uint64_t val64;
    uint8_t  payload[96];
    char     text[112];
};
static_assert(sizeof(MicaAcmGluD3d10ClfsOpReq) == 256u, "MicaAcmGluD3d10ClfsOpReq must be 256 bytes");

struct MicaM95Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t acmStreamsActive;
    uint32_t acmConvertsTotal;
    uint32_t gluProjectsTotal;
    uint32_t d3d10DevicesActive;
    uint32_t d3d10DrawsTotal;
    uint32_t clfsHandlesActive;
    uint32_t clfsAppendsTotal;
    uint32_t reclaimedAcm;
    uint32_t reclaimedD3d10;
    uint32_t reclaimedClfs;
    uint32_t apOpsTotal;
    uint32_t wdkAtomTableCalls;
    uint32_t reserved[8];
};
static_assert(sizeof(MicaM95Telemetry) == 96u, "MicaM95Telemetry must be 96 bytes");

struct MicaM95WdkAuditReply {
    uint32_t magic;
    uint32_t wdkExportCount;
    uint32_t createDestroyOk;
    uint32_t addLookupQueryOk;
    uint32_t pinEmptyProtectOk;
    uint32_t deleteEmptyAllOk;
    uint16_t atom1Observed;
    uint16_t atom2Observed;
    uint32_t refCountObserved;
    uint32_t pinCountObserved;
    uint32_t wdkCallsTotal;
    uint32_t reserved[6];
};
static_assert(sizeof(MicaM95WdkAuditReply) == 64u, "MicaM95WdkAuditReply must be 64 bytes");

} // namespace micant::abi
