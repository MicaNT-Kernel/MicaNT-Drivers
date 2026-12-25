#pragma once
// ============================================================================
// MicaNT: Canonical Milestone 96 Shared ABI — 98 Sovereign Known System32 DLLs
// (usp10.dll 95th, msvfw32.dll 96th, ntdsapi.dll 97th, lz32.dll 98th),
// 113 API-Set v6 Contracts & LANDMARK 400-EXPORT UNIQUE WDK!
// (include/micant/shared/abi/usp_vfw_ntds_lz96.hpp)
//
// Zero host STL dependencies. Shared cleanly across ntoskrnl.exe, .sys drivers,
// System32 Known DLLs, and Ring-3 tests.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M96_MAGIC                = 0x4D393630u; // 'M960'
inline constexpr uint32_t MICA_IOCTL_DIAG_M96_WDK_AUDIT = 0x00220148u;

// Disjoint per-PID kernel handle tags (zero collision with M32..M95 tags 0x10..0xC8)
inline constexpr uint64_t MICA_VFW_HANDLE_TAG  = 0xCA000000ULL;
inline constexpr uint64_t MICA_NTDS_HANDLE_TAG = 0xCC000000ULL;
inline constexpr uint64_t MICA_LZ32_HANDLE_TAG = 0xCE000000ULL;

// SSN 0x130: NtUspVfwNtdsLzOpMica operation codes
inline constexpr uint32_t MICA_M96_OP_USP_NOTE_SHAPE   = 1u;
inline constexpr uint32_t MICA_M96_OP_VFW_OPEN         = 2u;
inline constexpr uint32_t MICA_M96_OP_VFW_CLOSE        = 3u;
inline constexpr uint32_t MICA_M96_OP_NTDS_BIND        = 4u;
inline constexpr uint32_t MICA_M96_OP_NTDS_UNBIND      = 5u;
inline constexpr uint32_t MICA_M96_OP_NTDS_CRACK       = 6u;
inline constexpr uint32_t MICA_M96_OP_LZ32_OPEN        = 7u;
inline constexpr uint32_t MICA_M96_OP_LZ32_CLOSE       = 8u;
inline constexpr uint32_t MICA_M96_OP_LZ32_READ        = 9u;
inline constexpr uint32_t MICA_M96_OP_LZ32_SEEK        = 10u;

struct MicaUspVfwNtdsLzOpReq {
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
static_assert(sizeof(MicaUspVfwNtdsLzOpReq) == 256u, "MicaUspVfwNtdsLzOpReq must be 256 bytes");

struct MicaM96Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t uspShapesTotal;
    uint32_t vfwHandlesActive;
    uint32_t ntdsHandlesActive;
    uint32_t ntdsCracksTotal;
    uint32_t lz32HandlesActive;
    uint32_t lz32ReadsTotal;
    uint32_t reclaimedVfw;
    uint32_t reclaimedNtds;
    uint32_t reclaimedLz32;
    uint32_t apOpsTotal;
    uint32_t wdkNetAddrExCalls;
    uint32_t reserved[9];
};
static_assert(sizeof(MicaM96Telemetry) == 96u, "MicaM96Telemetry must be 96 bytes");

struct MicaM96WdkAuditReply {
    uint32_t magic;
    uint32_t wdkExportCount;
    uint32_t ethAnsiRoundTripOk;
    uint32_t ethWideRoundTripOk;
    uint32_t ipv4ExRoundTripOk;
    uint32_t ipv6ExRoundTripOk;
    uint32_t ipv4PortObserved;
    uint32_t ipv6PortObserved;
    uint32_t ipv6ScopeObserved;
    uint32_t wdkCallsTotal;
    uint32_t reserved[6];
};
static_assert(sizeof(MicaM96WdkAuditReply) == 64u, "MicaM96WdkAuditReply must be 64 bytes");

} // namespace micant::abi
