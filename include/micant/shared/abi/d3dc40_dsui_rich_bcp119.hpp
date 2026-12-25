#pragma once
// ============================================================================
// MicaNT: Milestone 119 LANDMARK (#190 Known DLLs! | 205 API-Sets | 584 WDK!)
//   190 Sovereign Known System32 DLLs:
//     d3dcompiler_40.dll (187th), dsuiext.dll (188th),
//     riched20.dll       (189th), odbcbcp.dll (#190 LANDMARK!)
//   205 API-Set v6 Contracts | LANDMARK 584 Unique WDK Exports (580 IAT)
//   Extended 16-Bit Handle Tags: 0xFF2B (DSUI) / 0xFF2C (RICHED) / 0xFF2D (BCP)
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M119_MAGIC = 0x4D313139u; // 'M119'
inline constexpr uint32_t MICA_IOCTL_DIAG_M119_WDK_AUDIT = 0x002201A4u;

// Disjoint Extended 16-Bit Per-PID Handle Tags under 0xFF000000ULL
inline constexpr uint64_t MICA_DSUI_HANDLE_TAG   = 0xFF2B0000ULL;
inline constexpr uint64_t MICA_RICHED_HANDLE_TAG = 0xFF2C0000ULL;
inline constexpr uint64_t MICA_BCP_HANDLE_TAG    = 0xFF2D0000ULL;

// Op codes for NtD3dc40DsuiRichBcpOpMica (SSN 0x15E)
inline constexpr uint32_t MICA_M119_OP_D3DC40_NOTE  = 1u;
inline constexpr uint32_t MICA_M119_OP_DSUI_OPEN    = 2u;
inline constexpr uint32_t MICA_M119_OP_DSUI_CLOSE   = 3u;
inline constexpr uint32_t MICA_M119_OP_DSUI_NOTE    = 4u;
inline constexpr uint32_t MICA_M119_OP_RICHED_OPEN  = 5u;
inline constexpr uint32_t MICA_M119_OP_RICHED_CLOSE = 6u;
inline constexpr uint32_t MICA_M119_OP_RICHED_NOTE  = 7u;
inline constexpr uint32_t MICA_M119_OP_BCP_OPEN     = 8u;
inline constexpr uint32_t MICA_M119_OP_BCP_CLOSE    = 9u;
inline constexpr uint32_t MICA_M119_OP_BCP_NOTE     = 10u;

#pragma pack(push, 1)

struct MicaControllerObject {
    uint16_t type;
    uint16_t size;
    uint32_t busy;
    uint32_t extSize;
    uint32_t reserved;
    uint64_t controllerExtension;
    uint64_t lastDeviceObj;
    uint64_t lastContext;
    uint64_t allocCount;
};
static_assert(sizeof(MicaControllerObject) == 48u, "MicaControllerObject must be 48 bytes");

struct MicaD3dc40DsuiRichBcpOpReq {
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
static_assert(sizeof(MicaD3dc40DsuiRichBcpOpReq) == 256u, "MicaD3dc40DsuiRichBcpOpReq must be 256 bytes");

struct MicaM119Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t d3dc40Ops;
    uint32_t dsuiOps;
    uint32_t richedOps;
    uint32_t bcpOps;
    uint32_t dsuiActive;
    uint32_t richedActive;
    uint32_t bcpActive;
    uint32_t reclaimedDsui;
    uint32_t reclaimedRiched;
    uint32_t reclaimedBcp;
    uint32_t apOpsTotal;
    uint32_t wdk584Calls;
    uint32_t dsuiOpened;
    uint32_t richedOpened;
    uint32_t bcpOpened;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM119Telemetry) == 96u, "MicaM119Telemetry must be 96 bytes");

struct MicaM119WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t remLockWaitOk;
    uint32_t controllerOk;
    uint32_t timeAndDelayOk;
    uint32_t waitMultipleOk;
    uint32_t interruptTimeLo;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM119WdkAuditReply) == 64u, "MicaM119WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
