#pragma once
// ============================================================================
// MicaNT: Milestone 117 DOUBLE LANDMARK (#180 Known DLLs & 605/605 Live Tests!)
//   182 Sovereign Known System32 DLLs:
//     d3dcompiler_42.dll (179th), xinput1_1.dll (#180 LANDMARK!),
//     sfc_os.dll         (181st), mscat32.dll   (182nd)
//   197 API-Set v6 Contracts | LANDMARK 568 Unique WDK Exports (564 IAT)
//   Extended 16-Bit Handle Tags: 0xFF25 (CATADM) / 0xFF26 (CATINF) / 0xFF27 (CATCDF)
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M117_MAGIC = 0x4D313137u; // 'M117'
inline constexpr uint32_t MICA_IOCTL_DIAG_M117_WDK_AUDIT = 0x0022019Cu;

// Disjoint Extended 16-Bit Per-PID Handle Tags under 0xFF000000ULL
inline constexpr uint64_t MICA_CATADM_HANDLE_TAG = 0xFF250000ULL;
inline constexpr uint64_t MICA_CATINF_HANDLE_TAG = 0xFF260000ULL;
inline constexpr uint64_t MICA_CATCDF_HANDLE_TAG = 0xFF270000ULL;

// Op codes for NtD3dc42Xi1SfcCatOpMica (SSN 0x15A)
inline constexpr uint32_t MICA_M117_OP_D3DC42_NOTE = 1u;
inline constexpr uint32_t MICA_M117_OP_XI1_NOTE    = 2u;
inline constexpr uint32_t MICA_M117_OP_SFC_NOTE    = 3u;
inline constexpr uint32_t MICA_M117_OP_CATADM_OPEN  = 4u;
inline constexpr uint32_t MICA_M117_OP_CATADM_CLOSE = 5u;
inline constexpr uint32_t MICA_M117_OP_CATINF_OPEN  = 6u;
inline constexpr uint32_t MICA_M117_OP_CATINF_CLOSE = 7u;
inline constexpr uint32_t MICA_M117_OP_CATCDF_OPEN  = 8u;
inline constexpr uint32_t MICA_M117_OP_CATCDF_CLOSE = 9u;
inline constexpr uint32_t MICA_M117_OP_CAT_NOTE     = 10u;

#pragma pack(push, 1)

struct MicaD3dc42Xi1SfcCatOpReq {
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
static_assert(sizeof(MicaD3dc42Xi1SfcCatOpReq) == 256u, "MicaD3dc42Xi1SfcCatOpReq must be 256 bytes");

struct MicaM117Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t d3dc42Ops;
    uint32_t xi1Ops;
    uint32_t sfcOps;
    uint32_t catOps;
    uint32_t catAdmActive;
    uint32_t catInfActive;
    uint32_t catCdfActive;
    uint32_t reclaimedAdm;
    uint32_t reclaimedInf;
    uint32_t reclaimedCdf;
    uint32_t apOpsTotal;
    uint32_t wdk568Calls;
    uint32_t catAdmOpened;
    uint32_t catInfOpened;
    uint32_t catCdfOpened;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM117Telemetry) == 96u, "MicaM117Telemetry must be 96 bytes");

struct MicaM117WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t vaAndThreadProcOk;
    uint32_t wdmAndNumaOk;
    uint32_t pnpNotifyOk;
    uint32_t highestNode;
    uint32_t curProcIdx;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM117WdkAuditReply) == 64u, "MicaM117WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
