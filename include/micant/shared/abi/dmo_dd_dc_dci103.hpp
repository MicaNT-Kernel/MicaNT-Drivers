#pragma once
// ============================================================================
// MicaNT: Milestone 103 Shared ABI — DirectX Media Objects (msdmo.dll 123rd),
// DirectDraw (ddraw.dll 124th), DirectComposition (dcomp.dll 125th),
// Display Control Interface (dciman32.dll 126th), 141 API-Sets & LANDMARK 456 WDK!
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M103_MAGIC = 0x4D313033u; // 'M103'
inline constexpr uint32_t MICA_IOCTL_DIAG_M103_WDK_AUDIT = 0x00220164u;

// Disjoint per-PID Ring-0 Handle Tags for Milestone 103 (0xF4 / 0xF6 / 0xF8)
inline constexpr uint64_t MICA_DDRAW_HANDLE_TAG = 0xF4000000ULL;
inline constexpr uint64_t MICA_DCOMP_HANDLE_TAG = 0xF6000000ULL;
inline constexpr uint64_t MICA_DCI_HANDLE_TAG   = 0xF8000000ULL;

// Op codes for NtDmoDdDcDciOpMica (SSN 0x13E)
inline constexpr uint32_t MICA_M103_OP_DMO_NOTE        = 1u;
inline constexpr uint32_t MICA_M103_OP_DDRAW_OPEN      = 2u;
inline constexpr uint32_t MICA_M103_OP_DDRAW_CLOSE     = 3u;
inline constexpr uint32_t MICA_M103_OP_DDRAW_NOTE      = 4u;
inline constexpr uint32_t MICA_M103_OP_DCOMP_OPEN      = 5u;
inline constexpr uint32_t MICA_M103_OP_DCOMP_CLOSE     = 6u;
inline constexpr uint32_t MICA_M103_OP_DCOMP_COMMIT    = 7u;
inline constexpr uint32_t MICA_M103_OP_DCI_OPEN        = 8u;
inline constexpr uint32_t MICA_M103_OP_DCI_CLOSE       = 9u;
inline constexpr uint32_t MICA_M103_OP_DCI_NOTE        = 10u;

// Binary-exact Windows NT x64 RTL_RUN_ONCE (8 bytes)
union MicaRtlRunOnce {
    void*    ptr;
    uint64_t value;
};
static_assert(sizeof(MicaRtlRunOnce) == 8u, "MicaRtlRunOnce must be 8 bytes");

using MicaRtlRunOnceInitFn = uint32_t (*)(MicaRtlRunOnce* runOnce, void* parameter, void** context) noexcept;

// RTL_RUN_ONCE flags (authentic WinNT)
inline constexpr uint32_t MICA_RTL_RUN_ONCE_CHECK_ONLY = 0x00000001u;
inline constexpr uint32_t MICA_RTL_RUN_ONCE_ASYNC      = 0x00000002u;
inline constexpr uint32_t MICA_RTL_RUN_ONCE_INIT_FAILED= 0x00000004u;

#pragma pack(push, 1)

struct MicaDmoDdDcDciOpReq {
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
static_assert(sizeof(MicaDmoDdDcDciOpReq) == 256u, "MicaDmoDdDcDciOpReq must be 256 bytes");

struct MicaM103Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t dmoOps;
    uint32_t ddrawOps;
    uint32_t dcompOps;
    uint32_t dciOps;
    uint32_t ddrawHandlesActive;
    uint32_t dcompHandlesActive;
    uint32_t dciHandlesActive;
    uint32_t reclaimedDDraw;
    uint32_t reclaimedDComp;
    uint32_t reclaimedDci;
    uint32_t apOpsTotal;
    uint32_t wdkRunOnceSdCalls;
    uint32_t totalDCompCommits;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM103Telemetry) == 96u, "MicaM103Telemetry must be 96 bytes");

struct MicaM103WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t runOnceSyncOk;
    uint32_t runOnceExecCount;
    uint32_t runOnceContextVal;
    uint32_t sdControlBefore;
    uint32_t sdControlAfter;
    uint32_t validRelSdOk;
    uint32_t utf8InitLen;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM103WdkAuditReply) == 64u, "MicaM103WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
