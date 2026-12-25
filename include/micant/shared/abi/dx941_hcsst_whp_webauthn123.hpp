#pragma once
// ============================================================================
// MicaNT: Milestone 123 (206 Sovereign Known System32 DLLs!)
//   d3dx9_41.dll (203rd), computestorage.dll (204th),
//   winhvplatform.dll (205th), webauthn.dll (206th)
//   221 API-Set v6 Contracts | 616 Unique WDK Exports (612 micadiag.sys IAT!)
//   Extended 16-Bit Handle Tags: 0xFF37 (DX941) / 0xFF38 (WHP) / 0xFF39 (WEBAUTHN)
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M123_MAGIC = 0x4D313233u; // 'M123'
inline constexpr uint32_t MICA_IOCTL_DIAG_M123_WDK_AUDIT = 0x002201B4u;

// Disjoint Extended 16-Bit Per-PID Handle Tags under 0xFF000000ULL
inline constexpr uint64_t MICA_D3DX941_HANDLE_TAG  = 0xFF370000ULL;
inline constexpr uint64_t MICA_WHP_HANDLE_TAG      = 0xFF380000ULL;
inline constexpr uint64_t MICA_WEBAUTHN_HANDLE_TAG = 0xFF390000ULL;

// Op codes for NtDx941HcsStWhpWebAuthnOpMica (SSN 0x166)
inline constexpr uint32_t MICA_M123_OP_DX941_OPEN     = 1u;
inline constexpr uint32_t MICA_M123_OP_DX941_CLOSE    = 2u;
inline constexpr uint32_t MICA_M123_OP_DX941_NOTE     = 3u;
inline constexpr uint32_t MICA_M123_OP_HCSST_NOTE     = 4u;
inline constexpr uint32_t MICA_M123_OP_WHP_OPEN       = 5u;
inline constexpr uint32_t MICA_M123_OP_WHP_CLOSE      = 6u;
inline constexpr uint32_t MICA_M123_OP_WHP_NOTE       = 7u;
inline constexpr uint32_t MICA_M123_OP_WEBAUTHN_OPEN  = 8u;
inline constexpr uint32_t MICA_M123_OP_WEBAUTHN_CLOSE = 9u;
inline constexpr uint32_t MICA_M123_OP_WEBAUTHN_NOTE  = 10u;

#pragma pack(push, 1)

struct MicaPagedLookaside {
    uint32_t magic;      // 0x504C414Cu ('PLAL')
    uint32_t size;
    uint32_t tag;
    uint32_t depth;
    uint32_t totalAllocs;
    uint32_t totalFrees;
    uint32_t activeCount;
    uint32_t flags;
};
static_assert(sizeof(MicaPagedLookaside) == 32u, "MicaPagedLookaside must be 32 bytes");

struct MicaDx941HcsStWhpWebAuthnOpReq {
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
static_assert(sizeof(MicaDx941HcsStWhpWebAuthnOpReq) == 256u, "MicaDx941HcsStWhpWebAuthnOpReq must be 256 bytes");

struct MicaM123Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t dx941Ops;
    uint32_t hcsStOps;
    uint32_t whpOps;
    uint32_t webAuthnOps;
    uint32_t dx941Active;
    uint32_t whpActive;
    uint32_t webAuthnActive;
    uint32_t reclaimedDx941;
    uint32_t reclaimedWhp;
    uint32_t reclaimedWebAuthn;
    uint32_t apOpsTotal;
    uint32_t wdk616Calls;
    uint32_t dx941Opened;
    uint32_t whpOpened;
    uint32_t webAuthnOpened;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM123Telemetry) == 96u, "MicaM123Telemetry must be 96 bytes");

struct MicaM123WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t drvExtAndDosOk;
    uint32_t volAndSymOk;
    uint32_t cacheMemAndMdlOk;
    uint32_t pagedLookasideOk;
    uint32_t dosNameLen;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM123WdkAuditReply) == 64u, "MicaM123WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
