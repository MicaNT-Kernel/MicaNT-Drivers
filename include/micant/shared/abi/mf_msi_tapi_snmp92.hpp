#pragma once
// ============================================================================
// MicaNT: Canonical Milestone 92 Shared ABI — Media Foundation (mfplat.dll 79th),
// Windows Installer (msi.dll 80th — Landmark 80 Known DLLs!), TAPI 2.2
// (tapi32.dll 81st), SNMP Utility Runtime (snmpapi.dll 82nd), 97 API-Sets &
// Landmark 368-Export Unique WDK
// (include/micant/shared/abi/mf_msi_tapi_snmp92.hpp)
//
// Zero host STL dependencies. Shared cleanly across ntoskrnl.exe, .sys drivers,
// System32 Known DLLs, and Ring-3 tests.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M92_MAGIC                = 0x4D393230u; // 'M920'
inline constexpr uint32_t MICA_IOCTL_DIAG_M92_WDK_AUDIT = 0x00220138u;

// Disjoint per-PID kernel handle tags (zero collision with M32..M91 tags 0x10..0xAE)
inline constexpr uint64_t MICA_MF_HANDLE_TAG   = 0xB0000000ULL;
inline constexpr uint64_t MICA_MSI_HANDLE_TAG  = 0xB2000000ULL;
inline constexpr uint64_t MICA_TAPI_HANDLE_TAG = 0xB4000000ULL;

// SSN 0x128: NtMfMsiTapiSnmpOpMica operation codes
inline constexpr uint32_t MICA_M92_OP_MF_STARTUP         = 1u;
inline constexpr uint32_t MICA_M92_OP_MF_SHUTDOWN        = 2u;
inline constexpr uint32_t MICA_M92_OP_MF_NOTE_SAMPLE     = 3u;
inline constexpr uint32_t MICA_M92_OP_MSI_CREATE_REC     = 4u;
inline constexpr uint32_t MICA_M92_OP_MSI_CLOSE_HANDLE   = 5u;
inline constexpr uint32_t MICA_M92_OP_MSI_NOTE_FORMAT    = 6u;
inline constexpr uint32_t MICA_M92_OP_TAPI_INIT_APP      = 7u;
inline constexpr uint32_t MICA_M92_OP_TAPI_SHUTDOWN      = 8u;
inline constexpr uint32_t MICA_M92_OP_TAPI_OPEN_LINE     = 9u;
inline constexpr uint32_t MICA_M92_OP_TAPI_CLOSE_LINE    = 10u;
inline constexpr uint32_t MICA_M92_OP_SNMP_NOTE_OP       = 11u;

// Authentic Windows NT GENERIC_MAPPING (16 bytes) for RtlMapGenericMask
struct MicaGenericMapping {
    uint32_t genericRead;
    uint32_t genericWrite;
    uint32_t genericExecute;
    uint32_t genericAll;
};
static_assert(sizeof(MicaGenericMapping) == 16u, "MicaGenericMapping must be 16 bytes");

// Authentic Windows NT LUID_AND_ATTRIBUTES (12 bytes) for RtlCopyLuidAndAttributesArray
struct MicaDdkLuidAndAttributes {
    uint32_t luidLowPart;
    int32_t  luidHighPart;
    uint32_t attributes;
};
static_assert(sizeof(MicaDdkLuidAndAttributes) == 12u, "MicaDdkLuidAndAttributes must be 12 bytes");

struct MicaMfMsiTapiSnmpOpReq {
    uint32_t op;
    uint32_t status;
    uint64_t handle;
    uint64_t handle2;
    uint32_t param1;
    uint32_t param2;
    uint32_t outVal1;
    uint32_t outVal2;
    uint64_t val64;
    char     text[96];
    char     extra[112];
};
static_assert(sizeof(MicaMfMsiTapiSnmpOpReq) == 256u, "MicaMfMsiTapiSnmpOpReq must be 256 bytes");

struct MicaM92Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t mfSessionsActive;
    uint32_t mfSessionsTotal;
    uint32_t mfSamplesNoted;
    uint32_t msiHandlesActive;
    uint32_t msiHandlesTotal;
    uint32_t msiFormatsTotal;
    uint32_t tapiHandlesActive;
    uint32_t tapiHandlesTotal;
    uint32_t snmpOpsTotal;
    uint32_t reclaimedMf;
    uint32_t reclaimedMsi;
    uint32_t reclaimedTapi;
    uint32_t apOpsTotal;
    uint32_t wdkStrMaskLuidCalls;
    uint32_t reserved[6];
};
static_assert(sizeof(MicaM92Telemetry) == 96u, "MicaM92Telemetry must be 96 bytes");

struct MicaM92WdkAuditReply {
    uint32_t magic;
    uint32_t wdkExportCount;
    uint32_t unicodeOpsOk;
    uint32_t ipv4WideOk;
    uint32_t accessMaskOk;
    uint32_t luidArrayOk;
    uint32_t parsedIpv4NetOrder;
    uint32_t mappedMaskOut;
    uint32_t luidArrCopiedCount;
    uint32_t wdkCallsTotal;
    uint32_t reserved[6];
};
static_assert(sizeof(MicaM92WdkAuditReply) == 64u, "MicaM92WdkAuditReply must be 64 bytes");

} // namespace micant::abi
