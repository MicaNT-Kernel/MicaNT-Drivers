// ============================================================================
// MicaNT: Canonical NT Local Security Authority (LSA), Impersonation &
//         Security Audit Event Log ABI (Milestone 56)
// (include/micant/shared/abi/lsa_audit.hpp)
//
// Description:
//   Zero-STL freestanding ABI shared across Ring-0 ntoskrnl.exe, Ring-3
//   ntdll.dll, advapi32.dll, lsass.exe, and native Win32 applications:
//     - SSN 0xDD: NtCreateToken (TCB/SE_CREATE_TOKEN_PRIVILEGE gated primary &
//       impersonation token minting with Logon Session AuthenticationId LUID)
//     - SSN 0xDE: NtImpersonateTokenMica (ImpersonateLoggedOnUser, ImpersonateSelf,
//       RevertToSelf, OpenThreadToken — live effective-token switching in Ring-0!)
//     - SSN 0xDF: NtQuerySecurityAuditLogMica (Ring-0 Security Audit Log ring buffer:
//       Event 4624/4625/4634/4663/4672/4673 + MicaSrmLsaTelemetry)
//     - SSN 0xE0: NtLogonSessionOpMica (Logon Session LUID table registration,
//       enumeration, logoff termination, token LUID query & LSA audit emission)
//     - ALPC \LsaAuthenticationPort RPC contract between advapi32.dll (LogonUserW)
//       and Ring-3 lsass.exe backed by live HKLM\SAM & HKLM\SECURITY regf hives!
//
// Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
// ============================================================================

#pragma once

#include <cstdint>
#include "micant/shared/abi/security.hpp"

namespace micant::abi {

inline constexpr uint32_t MICA_SRM_LSA_56_MAGIC        = 0x53453536u; // 'SE56'
inline constexpr const char* MICA_LSA_AUTH_PORT_NAME   = "\\LsaAuthenticationPort";

// Additional Authentic Windows NT Security Status Codes
inline constexpr uint32_t MICA_STATUS_LOGON_FAILURE    = 0xC000006Du; // ERROR_LOGON_FAILURE (1326)
inline constexpr uint32_t MICA_STATUS_NO_TOKEN         = 0xC000007Cu; // ERROR_NO_TOKEN (1008)

// Canonical Windows NT SECURITY_IMPERSONATION_LEVEL
inline constexpr uint32_t MICA_SECURITY_ANONYMOUS      = 0u;
inline constexpr uint32_t MICA_SECURITY_IDENTIFICATION = 1u;
inline constexpr uint32_t MICA_SECURITY_IMPERSONATION  = 2u;
inline constexpr uint32_t MICA_SECURITY_DELEGATION     = 3u;

// Canonical Windows NT LogonUser Logon Types (LOGON32_LOGON_*)
inline constexpr uint32_t MICA_LOGON32_LOGON_INTERACTIVE = 2u;
inline constexpr uint32_t MICA_LOGON32_LOGON_NETWORK     = 3u;
inline constexpr uint32_t MICA_LOGON32_LOGON_BATCH       = 4u;
inline constexpr uint32_t MICA_LOGON32_LOGON_SERVICE     = 5u;

// Authentic Windows NT System Logon LUID (SYSTEM_LUID = {0x3E7, 0})
inline constexpr uint32_t MICA_SYSTEM_LUID_LOW         = 0x000003E7u;

// Canonical Windows Security Audit Event IDs
inline constexpr uint32_t MICA_AUDIT_EVENT_LOGON_SUCCESS    = 4624u;
inline constexpr uint32_t MICA_AUDIT_EVENT_LOGON_FAILURE    = 4625u;
inline constexpr uint32_t MICA_AUDIT_EVENT_LOGOFF           = 4634u;
inline constexpr uint32_t MICA_AUDIT_EVENT_OBJECT_ACCESS    = 4663u;
inline constexpr uint32_t MICA_AUDIT_EVENT_SPECIAL_PRIVS    = 4672u;
inline constexpr uint32_t MICA_AUDIT_EVENT_PRIV_DENIED      = 4673u;

// SSN 0xDE Impersonation Operations
inline constexpr uint32_t MICA_IMP_OP_SET_TOKEN             = 1u; // ImpersonateLoggedOnUser
inline constexpr uint32_t MICA_IMP_OP_SELF                  = 2u; // ImpersonateSelf
inline constexpr uint32_t MICA_IMP_OP_REVERT                = 3u; // RevertToSelf
inline constexpr uint32_t MICA_IMP_OP_OPEN_THREAD_TOKEN     = 4u; // OpenThreadToken

// SSN 0xE0 Kernel Logon Session / LSA Operations
inline constexpr uint32_t MICA_LSA_KOP_REGISTER_SESSION     = 1u;
inline constexpr uint32_t MICA_LSA_KOP_TERMINATE_SESSION    = 2u;
inline constexpr uint32_t MICA_LSA_KOP_ENUM_SESSIONS        = 3u;
inline constexpr uint32_t MICA_LSA_KOP_RECORD_AUDIT         = 4u;
inline constexpr uint32_t MICA_LSA_KOP_QUERY_TOKEN_LUID     = 5u;

// ALPC \LsaAuthenticationPort Operations (Client <-> lsass.exe)
inline constexpr uint32_t MICA_LSA_RPC_LOGON_USER           = 1u;
inline constexpr uint32_t MICA_LSA_RPC_LOGOFF_SESSION       = 2u;
inline constexpr uint32_t MICA_LSA_RPC_QUERY_STATUS         = 3u;
inline constexpr uint32_t MICA_LSA_RPC_SHUTDOWN             = 4u;

// Domain User SID Builder (S-1-5-21-3800-1000-1000-<RID>; 500=Administrator, 1001=Daniel)
inline constexpr MicaSid makeDomainUserSid(uint32_t rid) noexcept {
    MicaSid s{};
    s.revision = 1u;
    s.subAuthorityCount = 5u;
    s.identifierAuthority[5] = 5u;
    s.subAuthority[0] = 21u;
    s.subAuthority[1] = 3800u;
    s.subAuthority[2] = 1000u;
    s.subAuthority[3] = 1000u;
    s.subAuthority[4] = rid;
    return s;
}

// SSN 0xDD: NtCreateToken (Strictly requires SE_CREATE_TOKEN_PRIVILEGE!)
struct MicaCreateTokenReq {
    uint32_t             targetOwnerPid{0u}; // 0 = callerPid; TCB/LSA may mint directly into ALPC clientPid
    uint32_t             tokenType{MICA_TOKEN_PRIMARY};
    uint32_t             impersonationLevel{MICA_SECURITY_IMPERSONATION};
    uint32_t             desiredAccess{MICA_TOKEN_ALL_ACCESS};
    uint32_t             integrityRid{MICA_SECURITY_MANDATORY_MEDIUM_RID};
    uint32_t             isElevated{0u};
    uint32_t             elevationType{MICA_TOKEN_ELEVATION_TYPE_DEFAULT};
    uint32_t             groupCount{0u};
    MicaLuid             authenticationId{};
    uint64_t             privilegesPresent{0u};
    uint64_t             privilegesEnabled{0u};
    MicaSid              userSid{};
    MicaSid              primaryGroupSid{};
    MicaSidAndAttributes groups[MICA_TOKEN_MAX_GROUPS]{};
    uint64_t             outTokenHandle{0u};
};
static_assert(sizeof(MicaCreateTokenReq) == 448, "MicaCreateTokenReq ABI mismatch");

// SSN 0xDE: NtImpersonateTokenMica
struct MicaImpersonateReq {
    uint32_t op{0u};
    uint32_t impersonationLevel{MICA_SECURITY_IMPERSONATION};
    uint32_t desiredAccess{MICA_TOKEN_ALL_ACCESS};
    uint32_t openAsSelf{0u};
    uint64_t tokenHandle{0u};
    uint64_t outTokenHandle{0u};
    uint32_t outImpersonating{0u};
    uint32_t outEffectiveLevel{0u};
};
static_assert(sizeof(MicaImpersonateReq) == 40, "MicaImpersonateReq ABI mismatch");

// SSN 0xDF: Ring-0 Security Audit Event Record
struct MicaSecurityAuditEntry {
    uint32_t sequenceId{0u};
    uint32_t eventId{0u};
    uint32_t pid{0u};
    uint32_t status{0u};
    uint64_t timestampTsc{0u};
    MicaLuid logonLuid{};
    MicaSid  userSid{};
    char     detail[32]{};
};
static_assert(sizeof(MicaSecurityAuditEntry) == 96, "MicaSecurityAuditEntry ABI mismatch");

// SSN 0xDF (op=0): Complete Milestone 56 SRM/LSA Telemetry Snapshot
struct MicaSrmLsaTelemetry {
    uint32_t magic{0u};
    uint32_t wdkExportsTotal{0u};
    uint32_t activeTokens{0u};
    uint32_t activeTokenHandles{0u};
    uint32_t activeImpersonations{0u};
    uint32_t activeLogonSessions{0u};
    uint32_t auditEntriesStored{0u};
    uint32_t auditEnabled{0u};
    uint64_t totalTokensCreatedViaNtCreateToken{0u};
    uint64_t totalCreateTokenDenials{0u};
    uint64_t totalImpersonations{0u};
    uint64_t totalReverts{0u};
    uint64_t totalLogonSessionsCreated{0u};
    uint64_t totalLogonSessionsClosed{0u};
    uint64_t totalAuditEventsRecorded{0u};
    uint64_t totalAuditLogonSuccess{0u};
    uint64_t totalAuditLogonFailure{0u};
    uint64_t totalAuditAccessDenied{0u};
    uint64_t totalAuditPrivDenied{0u};
    uint64_t totalWdkSeCalls{0u};
};
static_assert(sizeof(MicaSrmLsaTelemetry) == 128, "MicaSrmLsaTelemetry ABI mismatch");

// SSN 0xE0: Active Logon Session Descriptor
struct MicaLogonSessionInfo {
    MicaLuid logonId{};
    uint32_t logonType{0u};
    uint32_t ownerPid{0u};
    uint32_t activeTokens{0u};
    uint32_t isActive{0u};
    uint64_t logonTimeTsc{0u};
    MicaSid  userSid{};
    char     userName[24]{};
    char     domainName[24]{};
    char     authPackage[16]{};
};
static_assert(sizeof(MicaLogonSessionInfo) == 128, "MicaLogonSessionInfo ABI mismatch");

// SSN 0xE0: Kernel Logon Session / Audit / Token LUID Request
struct MicaLogonSessionOpReq {
    uint32_t op{0u};
    uint32_t logonType{0u};
    uint32_t targetPid{0u};
    uint32_t maxCount{0u};
    MicaLuid logonId{};
    uint64_t tokenHandle{0u};
    uint64_t outBufVa{0u};
    uint32_t outCount{0u};
    uint32_t auditEventId{0u};
    uint32_t auditStatus{0u};
    uint32_t outImpLevel{0u};
    MicaSid  userSid{};
    char     userName[24]{};
    char     domainName[24]{};
    char     authPackage[16]{};
    char     detail[32]{};
};
static_assert(sizeof(MicaLogonSessionOpReq) == 184, "MicaLogonSessionOpReq ABI mismatch");

// ALPC \LsaAuthenticationPort RPC Packet (Client <-> lsass.exe, 200 B <= 512 B ALPC max!)
struct MicaLsaAuthMsg {
    uint32_t magic{MICA_SRM_LSA_56_MAGIC};
    uint32_t op{0u};
    uint32_t logonType{MICA_LOGON32_LOGON_INTERACTIVE};
    uint32_t status{0u};
    uint32_t lsassPid{0u};
    uint32_t userRid{0u};
    uint32_t integrityRid{0u};
    uint32_t samUsersLoaded{0u};
    MicaLuid logonLuid{};
    uint64_t outTokenHandle{0u};
    char     userName[32]{};
    char     domainName[32]{};
    char     password[64]{};
    char     authPackage[24]{};
};
static_assert(sizeof(MicaLsaAuthMsg) == 200, "MicaLsaAuthMsg ABI mismatch");

} // namespace micant::abi
