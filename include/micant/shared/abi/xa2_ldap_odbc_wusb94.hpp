#pragma once
// ============================================================================
// MicaNT: Canonical Milestone 94 Shared ABI — LANDMARK 90 Known System32 DLLs!
// (xaudio2_9.dll 87th, wldap32.dll 88th, odbc32.dll 89th, winusb.dll 90th),
// 105 API-Set v6 Contracts & Landmark 384-Export WDK (Security Descriptor
// Self-Relative Serialization + ACL/SID Completion + IPv6 Wide Parser)!
// (include/micant/shared/abi/xa2_ldap_odbc_wusb94.hpp)
//
// Zero host STL dependencies. Shared cleanly across ntoskrnl.exe, .sys drivers,
// System32 Known DLLs, and Ring-3 tests.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M94_MAGIC                = 0x4D393430u; // 'M940'
inline constexpr uint32_t MICA_IOCTL_DIAG_M94_WDK_AUDIT = 0x00220140u;

// Disjoint per-PID kernel handle tags (zero collision with M32..M93 tags 0x10..0xBA)
inline constexpr uint64_t MICA_XAUDIO2_HANDLE_TAG = 0xBC000000ULL;
inline constexpr uint64_t MICA_LDAP_HANDLE_TAG    = 0xBE000000ULL;
inline constexpr uint64_t MICA_ODBC_HANDLE_TAG    = 0xC0000000ULL;
inline constexpr uint64_t MICA_WINUSB_HANDLE_TAG  = 0xC2000000ULL;

// Authentic Windows NT SE_SELF_RELATIVE control bit
inline constexpr uint16_t MICA_M94_SE_SELF_RELATIVE = 0x8000u;

// SSN 0x12C: NtXa2LdapOdbcWusbOpMica operation codes
inline constexpr uint32_t MICA_M94_OP_XA2_CREATE_ENGINE  = 1u;
inline constexpr uint32_t MICA_M94_OP_XA2_CLOSE_ENGINE   = 2u;
inline constexpr uint32_t MICA_M94_OP_XA2_SUBMIT_BUFFER  = 3u;
inline constexpr uint32_t MICA_M94_OP_LDAP_INIT          = 4u;
inline constexpr uint32_t MICA_M94_OP_LDAP_UNBIND        = 5u;
inline constexpr uint32_t MICA_M94_OP_LDAP_BIND          = 6u;
inline constexpr uint32_t MICA_M94_OP_LDAP_SEARCH        = 7u;
inline constexpr uint32_t MICA_M94_OP_ODBC_ALLOC_HANDLE  = 8u;
inline constexpr uint32_t MICA_M94_OP_ODBC_FREE_HANDLE   = 9u;
inline constexpr uint32_t MICA_M94_OP_ODBC_EXEC_QUERY    = 10u;
inline constexpr uint32_t MICA_M94_OP_WINUSB_INIT        = 11u;
inline constexpr uint32_t MICA_M94_OP_WINUSB_FREE        = 12u;
inline constexpr uint32_t MICA_M94_OP_WINUSB_CTRL_XFER   = 13u;
inline constexpr uint32_t MICA_M94_OP_WINUSB_PIPE_WRITE  = 14u;
inline constexpr uint32_t MICA_M94_OP_WINUSB_PIPE_READ   = 15u;

// Authentic Windows NT SECURITY_DESCRIPTOR_RELATIVE (20 bytes)
struct MicaSecurityDescriptorRelative {
    uint8_t  revision;
    uint8_t  sbz1;
    uint16_t control;
    uint32_t owner;
    uint32_t group;
    uint32_t sacl;
    uint32_t dacl;
};
static_assert(sizeof(MicaSecurityDescriptorRelative) == 20u, "MicaSecurityDescriptorRelative must be 20 bytes");

struct MicaXa2LdapOdbcWusbOpReq {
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
static_assert(sizeof(MicaXa2LdapOdbcWusbOpReq) == 256u, "MicaXa2LdapOdbcWusbOpReq must be 256 bytes");

struct MicaM94Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t xa2EnginesActive;
    uint32_t xa2BuffersSubmitted;
    uint32_t ldapSessionsActive;
    uint32_t ldapSearchesTotal;
    uint32_t odbcHandlesActive;
    uint32_t odbcQueriesTotal;
    uint32_t winUsbHandlesActive;
    uint32_t winUsbXfersTotal;
    uint32_t reclaimedXa2;
    uint32_t reclaimedLdap;
    uint32_t reclaimedOdbc;
    uint32_t reclaimedWinUsb;
    uint32_t apOpsTotal;
    uint32_t wdkSecSdIpv6Calls;
    uint32_t reserved[6];
};
static_assert(sizeof(MicaM94Telemetry) == 96u, "MicaM94Telemetry must be 96 bytes");

struct MicaM94WdkAuditReply {
    uint32_t magic;
    uint32_t wdkExportCount;
    uint32_t sidInspectOk;
    uint32_t aclInspectOk;
    uint32_t sdSelfRelRoundTripOk;
    uint32_t ipv6WideRoundTripOk;
    uint32_t sdSelfRelBytes;
    uint32_t aceCountObserved;
    uint32_t ipv6Word0Observed;
    uint32_t wdkCallsTotal;
    uint32_t reserved[6];
};
static_assert(sizeof(MicaM94WdkAuditReply) == 64u, "MicaM94WdkAuditReply must be 64 bytes");

} // namespace micant::abi
