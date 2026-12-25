#pragma once
// ============================================================================
// MicaNT: Milestone 106 Shared ABI — LANDMARK 153 API-Sets (150+!) & 480 WDK
//   138 Sovereign Known System32 DLLs:
//     scarddlg.dll (135th), mqrt.dll (136th),
//     qwave.dll    (137th), ndfapi.dll (138th)
//   Extended 16-Bit Handle Tags: 0xFF04 (MQRT) / 0xFF05 (QOS) / 0xFF06 (NDF)
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M106_MAGIC = 0x4D313036u; // 'M106'
inline constexpr uint32_t MICA_IOCTL_DIAG_M106_WDK_AUDIT = 0x00220170u;

// Disjoint Extended 16-Bit Per-PID Handle Tags under 0xFF000000ULL
inline constexpr uint64_t MICA_MQRT_HANDLE_TAG = 0xFF040000ULL;
inline constexpr uint64_t MICA_QOS_HANDLE_TAG  = 0xFF050000ULL;
inline constexpr uint64_t MICA_NDF_HANDLE_TAG  = 0xFF060000ULL;

// Op codes for NtScMqQosNdfOpMica (SSN 0x144)
inline constexpr uint32_t MICA_M106_OP_SCARD_NOTE   = 1u;
inline constexpr uint32_t MICA_M106_OP_MQ_OPEN      = 2u;
inline constexpr uint32_t MICA_M106_OP_MQ_CLOSE     = 3u;
inline constexpr uint32_t MICA_M106_OP_MQ_SEND      = 4u;
inline constexpr uint32_t MICA_M106_OP_MQ_RECV      = 5u;
inline constexpr uint32_t MICA_M106_OP_MQ_NOTE      = 6u;
inline constexpr uint32_t MICA_M106_OP_QOS_OPEN     = 7u;
inline constexpr uint32_t MICA_M106_OP_QOS_CLOSE    = 8u;
inline constexpr uint32_t MICA_M106_OP_QOS_ADD_FLOW = 9u;
inline constexpr uint32_t MICA_M106_OP_QOS_NOTE     = 10u;
inline constexpr uint32_t MICA_M106_OP_NDF_OPEN     = 11u;
inline constexpr uint32_t MICA_M106_OP_NDF_CLOSE    = 12u;
inline constexpr uint32_t MICA_M106_OP_NDF_DIAG     = 13u;

#pragma pack(push, 1)

struct MicaScMqQosNdfOpReq {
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
static_assert(sizeof(MicaScMqQosNdfOpReq) == 256u, "MicaScMqQosNdfOpReq must be 256 bytes");

struct MicaM106Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t scardDlgOps;
    uint32_t mqrtOps;
    uint32_t qwaveOps;
    uint32_t ndfOps;
    uint32_t mqrtHandlesActive;
    uint32_t qosHandlesActive;
    uint32_t ndfHandlesActive;
    uint32_t reclaimedMqrt;
    uint32_t reclaimedQos;
    uint32_t reclaimedNdf;
    uint32_t apOpsTotal;
    uint32_t wdkLargeIntCalls;
    uint32_t mqMessagesSent;
    uint32_t qosFlowsAdded;
    uint32_t ndfDiagnosesRun;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM106Telemetry) == 96u, "MicaM106Telemetry must be 96 bytes");

struct MicaM106WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t mulOk;
    uint32_t addSubOk;
    uint32_t shiftOk;
    uint32_t negConvOk;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[8];
};
static_assert(sizeof(MicaM106WdkAuditReply) == 64u, "MicaM106WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
