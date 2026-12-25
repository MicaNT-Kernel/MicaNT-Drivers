#pragma once
// ============================================================================
// MicaNT: Canonical Milestone 97 Shared ABI — LANDMARK 102 Sovereign Known
// System32 DLLs (rstrtmgr.dll 99th, slc.dll 100th LANDMARK!, sfc.dll 101st,
// sensapi.dll 102nd — CROSSING 100+ KNOWN DLLs!), 117 API-Set v6 Contracts &
// LANDMARK 408-EXPORT UNIQUE WDK (NT Kernel NLS Unicode/MultiByte/OEM)!
// (include/micant/shared/abi/rm_slc_sfc_sens97.hpp)
//
// Zero host STL dependencies. Shared cleanly across ntoskrnl.exe, .sys drivers,
// System32 Known DLLs, and Ring-3 tests.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M97_MAGIC                = 0x4D393730u; // 'M970'
inline constexpr uint32_t MICA_IOCTL_DIAG_M97_WDK_AUDIT = 0x0022014Cu;

// Disjoint per-PID kernel handle tags (zero collision with M32..M96 tags 0x10..0xCE)
inline constexpr uint64_t MICA_RM_HANDLE_TAG   = 0xD0000000ULL;
inline constexpr uint64_t MICA_SLC_HANDLE_TAG  = 0xD2000000ULL;
inline constexpr uint64_t MICA_SENS_HANDLE_TAG = 0xD4000000ULL;

// SSN 0x132: NtRmSlcSfcSensOpMica operation codes
inline constexpr uint32_t MICA_M97_OP_RM_START       = 1u;
inline constexpr uint32_t MICA_M97_OP_RM_REGISTER    = 2u;
inline constexpr uint32_t MICA_M97_OP_RM_GET_LIST    = 3u;
inline constexpr uint32_t MICA_M97_OP_RM_SHUTDOWN    = 4u;
inline constexpr uint32_t MICA_M97_OP_RM_RESTART     = 5u;
inline constexpr uint32_t MICA_M97_OP_RM_END         = 6u;
inline constexpr uint32_t MICA_M97_OP_SLC_OPEN       = 7u;
inline constexpr uint32_t MICA_M97_OP_SLC_CLOSE      = 8u;
inline constexpr uint32_t MICA_M97_OP_SLC_QUERY      = 9u;
inline constexpr uint32_t MICA_M97_OP_SLC_SET        = 10u;
inline constexpr uint32_t MICA_M97_OP_SFC_CHECK_FILE = 11u;
inline constexpr uint32_t MICA_M97_OP_SFC_ENUM_NEXT  = 12u;
inline constexpr uint32_t MICA_M97_OP_SENS_OPEN      = 13u;
inline constexpr uint32_t MICA_M97_OP_SENS_CLOSE     = 14u;
inline constexpr uint32_t MICA_M97_OP_SENS_PROBE     = 15u;

struct MicaRmSlcSfcSensOpReq {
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
static_assert(sizeof(MicaRmSlcSfcSensOpReq) == 256u, "MicaRmSlcSfcSensOpReq must be 256 bytes");

struct MicaM97Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t rmSessionsActive;
    uint32_t rmOpsTotal;
    uint32_t slcHandlesActive;
    uint32_t slcQueriesTotal;
    uint32_t sfcChecksTotal;
    uint32_t sensHandlesActive;
    uint32_t sensProbesTotal;
    uint32_t reclaimedRm;
    uint32_t reclaimedSlc;
    uint32_t reclaimedSens;
    uint32_t apOpsTotal;
    uint32_t wdkNlsCalls;
    uint32_t reserved[8];
};
static_assert(sizeof(MicaM97Telemetry) == 96u, "MicaM97Telemetry must be 96 bytes");

struct MicaM97WdkAuditReply {
    uint32_t magic;
    uint32_t wdkExportCount;
    uint32_t sizeQueriesOk;
    uint32_t mbRoundTripOk;
    uint32_t oemRoundTripOk;
    uint32_t upcaseRoundTripOk;
    uint32_t truncClampOk;
    uint32_t mbBytesObserved;
    uint32_t uniBytesObserved;
    uint32_t wdkCallsTotal;
    uint32_t reserved[6];
};
static_assert(sizeof(MicaM97WdkAuditReply) == 64u, "MicaM97WdkAuditReply must be 64 bytes");

} // namespace micant::abi
