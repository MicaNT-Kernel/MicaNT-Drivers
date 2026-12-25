#pragma once
// ============================================================================
// MicaNT: Milestone 120 (194 Known DLLs | 209 API-Sets | LANDMARK 592 WDK!)
//   194 Sovereign Known System32 DLLs:
//     d3dcompiler_39.dll (191st), icmp.dll  (192nd),
//     vssapi.dll         (193rd), iprop.dll (194th)
//   209 API-Set v6 Contracts | LANDMARK 592 Unique WDK Exports (588 IAT)
//   Extended 16-Bit Handle Tags: 0xFF2E (ICMP) / 0xFF2F (VSS) / 0xFF30 (IPROP)
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M120_MAGIC = 0x4D313230u; // 'M120'
inline constexpr uint32_t MICA_IOCTL_DIAG_M120_WDK_AUDIT = 0x002201A8u;

// Disjoint Extended 16-Bit Per-PID Handle Tags under 0xFF000000ULL
inline constexpr uint64_t MICA_ICMP_HANDLE_TAG  = 0xFF2E0000ULL;
inline constexpr uint64_t MICA_VSS_HANDLE_TAG   = 0xFF2F0000ULL;
inline constexpr uint64_t MICA_IPROP_HANDLE_TAG = 0xFF300000ULL;

// Op codes for NtD3dc39IcmpVssIpropOpMica (SSN 0x160)
inline constexpr uint32_t MICA_M120_OP_D3DC39_NOTE = 1u;
inline constexpr uint32_t MICA_M120_OP_ICMP_OPEN   = 2u;
inline constexpr uint32_t MICA_M120_OP_ICMP_CLOSE  = 3u;
inline constexpr uint32_t MICA_M120_OP_ICMP_NOTE   = 4u;
inline constexpr uint32_t MICA_M120_OP_VSS_OPEN    = 5u;
inline constexpr uint32_t MICA_M120_OP_VSS_CLOSE   = 6u;
inline constexpr uint32_t MICA_M120_OP_VSS_NOTE    = 7u;
inline constexpr uint32_t MICA_M120_OP_IPROP_OPEN  = 8u;
inline constexpr uint32_t MICA_M120_OP_IPROP_CLOSE = 9u;
inline constexpr uint32_t MICA_M120_OP_IPROP_NOTE  = 10u;

#pragma pack(push, 1)

struct MicaKQueue {
    uint32_t magic;
    uint32_t maxThreads;
    uint32_t count;
    uint32_t runDown;
    uint64_t entries[6];
};
static_assert(sizeof(MicaKQueue) == 64u, "MicaKQueue must be 64 bytes");

struct MicaKLockQueueHandle {
    uint64_t next;
    uint64_t lockPtr;
    uint8_t  oldIrql;
    uint8_t  reserved[7];
};
static_assert(sizeof(MicaKLockQueueHandle) == 24u, "MicaKLockQueueHandle must be 24 bytes");

struct MicaD3dc39IcmpVssIpropOpReq {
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
static_assert(sizeof(MicaD3dc39IcmpVssIpropOpReq) == 256u, "MicaD3dc39IcmpVssIpropOpReq must be 256 bytes");

struct MicaM120Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t d3dc39Ops;
    uint32_t icmpOps;
    uint32_t vssOps;
    uint32_t ipropOps;
    uint32_t icmpActive;
    uint32_t vssActive;
    uint32_t ipropActive;
    uint32_t reclaimedIcmp;
    uint32_t reclaimedVss;
    uint32_t reclaimedIprop;
    uint32_t apOpsTotal;
    uint32_t wdk592Calls;
    uint32_t icmpOpened;
    uint32_t vssOpened;
    uint32_t ipropOpened;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM120Telemetry) == 96u, "MicaM120Telemetry must be 96 bytes");

struct MicaM120WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t kqueueFifoHeadOk;
    uint32_t kqueueRundownOk;
    uint32_t queuedSpinLockOk;
    uint32_t removedFirstVal;
    uint32_t removedSecondVal;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM120WdkAuditReply) == 64u, "MicaM120WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
