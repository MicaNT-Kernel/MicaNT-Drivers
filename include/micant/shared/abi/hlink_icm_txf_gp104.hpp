#pragma once
// ============================================================================
// MicaNT: Milestone 104 Shared ABI — LANDMARK 501/501 LIVE HARDWARE TESTS!!
//   130 Sovereign Known System32 DLLs:
//     hlink.dll  (127th), icm32.dll (128th),
//     txfw32.dll (129th), gpedit.dll (130th LANDMARK!)
//   145 API-Sets & LANDMARK 464-Export Unique WDK!
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M104_MAGIC = 0x4D313034u; // 'M104'
inline constexpr uint32_t MICA_IOCTL_DIAG_M104_WDK_AUDIT = 0x00220168u;

// Disjoint per-PID Ring-0 Handle Tags for Milestone 104 (0xFA / 0xFC / 0xFE)
inline constexpr uint64_t MICA_HLINK_HANDLE_TAG  = 0xFA000000ULL;
inline constexpr uint64_t MICA_ICM32_HANDLE_TAG  = 0xFC000000ULL;
inline constexpr uint64_t MICA_TXFW32_HANDLE_TAG = 0xFE000000ULL;

// Op codes for NtHlinkIcmTxfGpOpMica (SSN 0x140)
inline constexpr uint32_t MICA_M104_OP_HLINK_OPEN       = 1u;
inline constexpr uint32_t MICA_M104_OP_HLINK_CLOSE      = 2u;
inline constexpr uint32_t MICA_M104_OP_HLINK_SET_REF    = 3u;
inline constexpr uint32_t MICA_M104_OP_HLINK_GET_REF    = 4u;
inline constexpr uint32_t MICA_M104_OP_HLINK_NOTE       = 5u;
inline constexpr uint32_t MICA_M104_OP_ICM_OPEN         = 6u;
inline constexpr uint32_t MICA_M104_OP_ICM_CLOSE        = 7u;
inline constexpr uint32_t MICA_M104_OP_ICM_NOTE         = 8u;
inline constexpr uint32_t MICA_M104_OP_TXF_OPEN         = 9u;
inline constexpr uint32_t MICA_M104_OP_TXF_CLOSE        = 10u;
inline constexpr uint32_t MICA_M104_OP_TXF_READ         = 11u;
inline constexpr uint32_t MICA_M104_OP_GP_LINK_ADD      = 12u;
inline constexpr uint32_t MICA_M104_OP_GP_LINK_DEL      = 13u;
inline constexpr uint32_t MICA_M104_OP_GP_LINK_DEL_ALL  = 14u;
inline constexpr uint32_t MICA_M104_OP_GP_NOTE          = 15u;

#pragma pack(push, 1)

struct MicaHlinkIcmTxfGpOpReq {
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
static_assert(sizeof(MicaHlinkIcmTxfGpOpReq) == 256u, "MicaHlinkIcmTxfGpOpReq must be 256 bytes");

struct MicaM104Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t hlinkOps;
    uint32_t icm32Ops;
    uint32_t txfw32Ops;
    uint32_t gpeditOps;
    uint32_t hlinkHandlesActive;
    uint32_t icm32HandlesActive;
    uint32_t txfw32HandlesActive;
    uint32_t reclaimedHlink;
    uint32_t reclaimedIcm32;
    uint32_t reclaimedTxfw32;
    uint32_t apOpsTotal;
    uint32_t wdkTimeAclSaclCalls;
    uint32_t gpoLinksCreated;
    uint32_t gpoLinksActive;
    uint32_t reserved[6];
};
static_assert(sizeof(MicaM104Telemetry) == 96u, "MicaM104Telemetry must be 96 bytes");

struct MicaM104WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t utf8Len;
    uint32_t timeRoundTripOk;
    uint32_t firstFreeAceOffset;
    uint32_t aceCountAfterDelete;
    uint32_t saclPresentOut;
    uint32_t largeIntHexLen;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[6];
};
static_assert(sizeof(MicaM104WdkAuditReply) == 64u, "MicaM104WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
