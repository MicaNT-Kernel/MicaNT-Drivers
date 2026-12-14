// ============================================================================
// MicaNT: Canonical NT Security Reference Monitor (Se) ABI
//         (SIDs, Privileges, Access Tokens, ACLs, Security Descriptors & MIC)
// (include/micant/shared/abi/security.hpp)
//
// Description:
//   Zero-STL freestanding ABI shared across Ring-0 ntoskrnl.exe, Ring-3
//   ntdll.dll, advapi32.dll, kernel32.dll, and native Win32 applications:
//     - Authentic Windows NT binary SIDs (S-1-5-18 SYSTEM, S-1-5-32-544 Admins,
//       S-1-5-32-545 Users, S-1-5-11 AuthUsers, S-1-1-0 Everyone,
//       S-1-16-0x0000..0x4000 Mandatory Integrity Labels)
//     - Authentic NT Privilege LUIDs (SeLoadDriverPrivilege, SeDebugPrivilege,
//       SeTcbPrivilege, SeShutdownPrivilege, SeAssignPrimaryTokenPrivilege...)
//     - Per-Process Primary & Restricted Access Tokens (MICA_TOKEN_HANDLE_TAG = 0x3C000000)
//     - Canonical ACL/ACE & SECURITY_DESCRIPTOR structures for Ring-0 SeAccessCheck
//       (Explicit Deny before Allow, Empty DACL = Deny All, NULL DACL = Allow All,
//        USE_FOR_DENY_ONLY group semantics, Restricted SID dual-check & MIC NO_WRITE_UP)
//
// Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
// ============================================================================

#pragma once

#include <cstdint>
#include "micant/shared/abi/sync.hpp"

namespace micant::abi {

// Disjoint 8-bit handle tag for Kernel Access Token handles
inline constexpr uint64_t MICA_TOKEN_HANDLE_TAG = 0x3C000000ULL;

// Authentic Windows NT Security Status Codes (MICA_STATUS_ACCESS_DENIED = 0xC0000022 from sync.hpp)
inline constexpr uint32_t MICA_STATUS_PRIVILEGE_NOT_HELD     = 0xC0000061u; // ERROR_PRIVILEGE_NOT_HELD (1314)
inline constexpr uint32_t MICA_STATUS_NOT_ALL_ASSIGNED       = 0x00000106u; // ERROR_NOT_ALL_ASSIGNED (1300)
inline constexpr uint32_t MICA_STATUS_BAD_IMPERSONATION_LVL  = 0xC00000A5u;
inline constexpr uint32_t MICA_STATUS_INVALID_SECURITY_DESCR = 0xC0000079u;
inline constexpr uint32_t MICA_STATUS_CANT_ENABLE_DENY_ONLY  = 0xC00002B3u;

// Authentic Windows NT Privilege LUID Values (LowPart)
inline constexpr uint32_t MICA_SE_CREATE_TOKEN_PRIVILEGE        = 2u;
inline constexpr uint32_t MICA_SE_ASSIGNPRIMARYTOKEN_PRIVILEGE  = 3u;
inline constexpr uint32_t MICA_SE_LOCK_MEMORY_PRIVILEGE         = 4u;
inline constexpr uint32_t MICA_SE_TCB_PRIVILEGE                 = 7u;
inline constexpr uint32_t MICA_SE_SECURITY_PRIVILEGE            = 8u;
inline constexpr uint32_t MICA_SE_TAKE_OWNERSHIP_PRIVILEGE      = 9u;
inline constexpr uint32_t MICA_SE_LOAD_DRIVER_PRIVILEGE         = 10u;
inline constexpr uint32_t MICA_SE_SYSTEM_PROFILE_PRIVILEGE      = 11u;
inline constexpr uint32_t MICA_SE_BACKUP_PRIVILEGE              = 17u;
inline constexpr uint32_t MICA_SE_RESTORE_PRIVILEGE             = 18u;
inline constexpr uint32_t MICA_SE_SHUTDOWN_PRIVILEGE            = 19u;
inline constexpr uint32_t MICA_SE_DEBUG_PRIVILEGE               = 20u;
inline constexpr uint32_t MICA_SE_IMPERSONATE_PRIVILEGE         = 29u;
inline constexpr uint32_t MICA_SE_MAX_PRIVILEGE_ID              = 35u;

// Privilege Attribute Flags (Authentic Win32 SE_PRIVILEGE_*)
inline constexpr uint32_t MICA_SE_PRIVILEGE_ENABLED_BY_DEFAULT  = 0x00000001u;
inline constexpr uint32_t MICA_SE_PRIVILEGE_ENABLED             = 0x00000002u;
inline constexpr uint32_t MICA_SE_PRIVILEGE_REMOVED             = 0x00000004u;

// Group SID Attribute Flags (Authentic Win32 SE_GROUP_*)
inline constexpr uint32_t MICA_SE_GROUP_MANDATORY               = 0x00000001u;
inline constexpr uint32_t MICA_SE_GROUP_ENABLED_BY_DEFAULT      = 0x00000002u;
inline constexpr uint32_t MICA_SE_GROUP_ENABLED                 = 0x00000004u;
inline constexpr uint32_t MICA_SE_GROUP_OWNER                   = 0x00000008u;
inline constexpr uint32_t MICA_SE_GROUP_USE_FOR_DENY_ONLY       = 0x00000010u;
inline constexpr uint32_t MICA_SE_GROUP_INTEGRITY               = 0x00000020u;
inline constexpr uint32_t MICA_SE_GROUP_INTEGRITY_ENABLED       = 0x00000040u;

// Token Access Rights (Authentic Win32 TOKEN_*)
inline constexpr uint32_t MICA_TOKEN_ASSIGN_PRIMARY             = 0x00000001u;
inline constexpr uint32_t MICA_TOKEN_DUPLICATE                  = 0x00000002u;
inline constexpr uint32_t MICA_TOKEN_IMPERSONATE                = 0x00000004u;
inline constexpr uint32_t MICA_TOKEN_QUERY                      = 0x00000008u;
inline constexpr uint32_t MICA_TOKEN_QUERY_SOURCE               = 0x00000010u;
inline constexpr uint32_t MICA_TOKEN_ADJUST_PRIVILEGES          = 0x00000020u;
inline constexpr uint32_t MICA_TOKEN_ADJUST_GROUPS              = 0x00000040u;
inline constexpr uint32_t MICA_TOKEN_ADJUST_DEFAULT             = 0x00000080u;
inline constexpr uint32_t MICA_TOKEN_ALL_ACCESS                 = 0x000F01FFu;

// Token Information Classes (Authentic Win32 TOKEN_INFORMATION_CLASS)
inline constexpr uint32_t MICA_TOKEN_INFO_USER                  = 1u;
inline constexpr uint32_t MICA_TOKEN_INFO_GROUPS                = 2u;
inline constexpr uint32_t MICA_TOKEN_INFO_PRIVILEGES            = 3u;
inline constexpr uint32_t MICA_TOKEN_INFO_OWNER                 = 4u;
inline constexpr uint32_t MICA_TOKEN_INFO_PRIMARY_GROUP         = 5u;
inline constexpr uint32_t MICA_TOKEN_INFO_TYPE                  = 8u;
inline constexpr uint32_t MICA_TOKEN_INFO_STATISTICS            = 10u;
inline constexpr uint32_t MICA_TOKEN_INFO_ELEVATION_TYPE        = 18u;
inline constexpr uint32_t MICA_TOKEN_INFO_ELEVATION             = 20u;
inline constexpr uint32_t MICA_TOKEN_INFO_INTEGRITY_LEVEL       = 25u;
inline constexpr uint32_t MICA_TOKEN_INFO_IS_RESTRICTED         = 26u;
inline constexpr uint32_t MICA_TOKEN_INFO_MICA_SNAPSHOT         = 0x4D49u; // Complete MicaTokenSnapshot

// Token Type & Elevation Type
inline constexpr uint32_t MICA_TOKEN_PRIMARY                    = 1u;
inline constexpr uint32_t MICA_TOKEN_IMPERSONATION              = 2u;
inline constexpr uint32_t MICA_TOKEN_ELEVATION_TYPE_DEFAULT     = 1u;
inline constexpr uint32_t MICA_TOKEN_ELEVATION_TYPE_FULL        = 2u;
inline constexpr uint32_t MICA_TOKEN_ELEVATION_TYPE_LIMITED     = 3u;

// Mandatory Integrity Level RIDs (S-1-16-<RID>)
inline constexpr uint32_t MICA_SECURITY_MANDATORY_UNTRUSTED_RID = 0x0000u;
inline constexpr uint32_t MICA_SECURITY_MANDATORY_LOW_RID       = 0x1000u;
inline constexpr uint32_t MICA_SECURITY_MANDATORY_MEDIUM_RID    = 0x2000u;
inline constexpr uint32_t MICA_SECURITY_MANDATORY_HIGH_RID      = 0x3000u;
inline constexpr uint32_t MICA_SECURITY_MANDATORY_SYSTEM_RID    = 0x4000u;

// Restricted Token / Filter Flags
inline constexpr uint32_t MICA_FILTER_DISABLE_MAX_PRIVILEGE     = 0x00000001u;
inline constexpr uint32_t MICA_FILTER_SANDBOX_INERT             = 0x00000002u;
inline constexpr uint32_t MICA_FILTER_LUA_TOKEN                 = 0x00000004u; // Strip Admins -> USE_FOR_DENY_ONLY & drop to Medium/Low IL
inline constexpr uint32_t MICA_FILTER_SET_INTEGRITY_LEVEL       = 0x00010000u; // Apply requested integrityRid (strictly <= parent IL)
inline constexpr uint32_t MICA_FILTER_SET_STANDARD_USER         = 0x00020000u; // Swap user SID to S-1-5-21-3800-1000-1000-1001

// Generic & Standard Access Rights
inline constexpr uint32_t MICA_ACCESS_DELETE                    = 0x00010000u;
inline constexpr uint32_t MICA_ACCESS_READ_CONTROL              = 0x00020000u;
inline constexpr uint32_t MICA_ACCESS_WRITE_DAC                 = 0x00040000u;
inline constexpr uint32_t MICA_ACCESS_WRITE_OWNER               = 0x00080000u;
inline constexpr uint32_t MICA_ACCESS_SYNCHRONIZE               = 0x00100000u;
inline constexpr uint32_t MICA_ACCESS_GENERIC_ALL               = 0x10000000u;
inline constexpr uint32_t MICA_ACCESS_GENERIC_EXECUTE           = 0x20000000u;
inline constexpr uint32_t MICA_ACCESS_GENERIC_WRITE             = 0x40000000u;
inline constexpr uint32_t MICA_ACCESS_GENERIC_READ              = 0x80000000u;

// Specific File / Registry Rights
inline constexpr uint32_t MICA_FILE_READ_DATA                   = 0x00000001u;
inline constexpr uint32_t MICA_FILE_WRITE_DATA                  = 0x00000002u;
inline constexpr uint32_t MICA_FILE_APPEND_DATA                 = 0x00000004u;
inline constexpr uint32_t MICA_KEY_QUERY_VALUE                  = 0x00000001u;
inline constexpr uint32_t MICA_KEY_SET_VALUE                    = 0x00000002u;
inline constexpr uint32_t MICA_KEY_CREATE_SUB_KEY               = 0x00000004u;
inline constexpr uint32_t MICA_KEY_READ                         = 0x00020019u;
inline constexpr uint32_t MICA_KEY_WRITE                        = 0x00020006u;
inline constexpr uint32_t MICA_KEY_ALL_ACCESS                   = 0x000F003Fu;

// Write-Intent Mask for Mandatory Integrity Control (NO_WRITE_UP)
inline constexpr uint32_t MICA_ACCESS_WRITE_INTENT_MASK =
    MICA_ACCESS_GENERIC_ALL | MICA_ACCESS_GENERIC_WRITE |
    MICA_ACCESS_DELETE | MICA_ACCESS_WRITE_DAC | MICA_ACCESS_WRITE_OWNER |
    MICA_FILE_WRITE_DATA | MICA_FILE_APPEND_DATA | MICA_KEY_SET_VALUE | MICA_KEY_CREATE_SUB_KEY;

// ACE Types
inline constexpr uint8_t MICA_ACCESS_ALLOWED_ACE_TYPE           = 0x00u;
inline constexpr uint8_t MICA_ACCESS_DENIED_ACE_TYPE            = 0x01u;
inline constexpr uint8_t MICA_SYSTEM_MANDATORY_LABEL_ACE_TYPE   = 0x11u;

inline constexpr uint32_t MICA_SID_MAX_SUB_AUTHORITIES          = 6u;
inline constexpr uint32_t MICA_TOKEN_MAX_GROUPS                 = 8u;
inline constexpr uint32_t MICA_TOKEN_MAX_RESTRICTED_SIDS        = 4u;
inline constexpr uint32_t MICA_ACL_MAX_ACES                     = 8u;

// Authentic Windows NT Binary SID (exact binary prefix match to WinNT SID!)
struct MicaSid {
    uint8_t  revision{1u};
    uint8_t  subAuthorityCount{0u};
    uint8_t  identifierAuthority[6]{}; // Big-endian 48-bit authority (byte[5]=5 -> NT Authority)
    uint32_t subAuthority[MICA_SID_MAX_SUB_AUTHORITIES]{};

    constexpr bool equals(const MicaSid& o) const noexcept {
        if (revision != o.revision || subAuthorityCount != o.subAuthorityCount) return false;
        for (uint32_t i = 0; i < 6u; ++i) {
            if (identifierAuthority[i] != o.identifierAuthority[i]) return false;
        }
        uint32_t cnt = (subAuthorityCount <= MICA_SID_MAX_SUB_AUTHORITIES)
                     ? subAuthorityCount : MICA_SID_MAX_SUB_AUTHORITIES;
        for (uint32_t i = 0; i < cnt; ++i) {
            if (subAuthority[i] != o.subAuthority[i]) return false;
        }
        return true;
    }
};
static_assert(sizeof(MicaSid) == 32);

struct MicaSidAndAttributes {
    MicaSid  sid{};
    uint32_t attributes{0u};
    uint32_t reserved{0u};
};
static_assert(sizeof(MicaSidAndAttributes) == 40);

struct MicaLuid {
    uint32_t lowPart{0u};
    int32_t  highPart{0};
};
static_assert(sizeof(MicaLuid) == 8);

struct MicaLuidAndAttributes {
    MicaLuid luid{};
    uint32_t attributes{0u};
};
static_assert(sizeof(MicaLuidAndAttributes) == 12);

// Canonical Well-Known SID Builders (constexpr freestanding!)
inline constexpr MicaSid makeWorldSid() noexcept {
    MicaSid s{}; s.revision = 1; s.subAuthorityCount = 1;
    s.identifierAuthority[5] = 1; s.subAuthority[0] = 0; // S-1-1-0
    return s;
}
inline constexpr MicaSid makeLocalSystemSid() noexcept {
    MicaSid s{}; s.revision = 1; s.subAuthorityCount = 1;
    s.identifierAuthority[5] = 5; s.subAuthority[0] = 18; // S-1-5-18
    return s;
}
inline constexpr MicaSid makeAuthenticatedUsersSid() noexcept {
    MicaSid s{}; s.revision = 1; s.subAuthorityCount = 1;
    s.identifierAuthority[5] = 5; s.subAuthority[0] = 11; // S-1-5-11
    return s;
}
inline constexpr MicaSid makeAdministratorsSid() noexcept {
    MicaSid s{}; s.revision = 1; s.subAuthorityCount = 2;
    s.identifierAuthority[5] = 5; s.subAuthority[0] = 32; s.subAuthority[1] = 544; // S-1-5-32-544
    return s;
}
inline constexpr MicaSid makeBuiltinUsersSid() noexcept {
    MicaSid s{}; s.revision = 1; s.subAuthorityCount = 2;
    s.identifierAuthority[5] = 5; s.subAuthority[0] = 32; s.subAuthority[1] = 545; // S-1-5-32-545
    return s;
}
inline constexpr MicaSid makeStandardUserSid() noexcept {
    MicaSid s{}; s.revision = 1; s.subAuthorityCount = 5;
    s.identifierAuthority[5] = 5;
    s.subAuthority[0] = 21; s.subAuthority[1] = 3800; s.subAuthority[2] = 1000;
    s.subAuthority[3] = 1000; s.subAuthority[4] = 1001; // S-1-5-21-3800-1000-1000-1001
    return s;
}
inline constexpr MicaSid makeMandatoryLabelSid(uint32_t integrityRid) noexcept {
    MicaSid s{}; s.revision = 1; s.subAuthorityCount = 1;
    s.identifierAuthority[5] = 16; s.subAuthority[0] = integrityRid; // S-1-16-<RID>
    return s;
}

// Canonical ACE / ACL / Security Descriptor for Ring-0 SeAccessCheck
struct MicaAce {
    uint8_t  aceType{MICA_ACCESS_ALLOWED_ACE_TYPE};
    uint8_t  aceFlags{0u};
    uint16_t reserved{0u};
    uint32_t accessMask{0u};
    MicaSid  sid{};
};
static_assert(sizeof(MicaAce) == 40);

struct MicaAcl {
    uint32_t aceCount{0u};
    uint32_t reserved{0u};
    MicaAce  aces[MICA_ACL_MAX_ACES]{};
};
static_assert(sizeof(MicaAcl) == 328);

struct MicaSecurityDescriptor {
    uint32_t revision{1u};
    uint32_t control{0u}; // Bit 0: SE_DACL_PRESENT (0 = NULL DACL Allow All; 1 = DACL enforced, 0 ACEs = Deny All!)
    MicaSid  ownerSid{};
    MicaSid  groupSid{};
    uint32_t mandatoryIntegrityRid{MICA_SECURITY_MANDATORY_UNTRUSTED_RID};
    uint32_t reserved{0u};
    MicaAcl  dacl{};
};
static_assert(sizeof(MicaSecurityDescriptor) == 408);

inline constexpr uint32_t MICA_SE_DACL_PRESENT = 0x00000004u;

// Complete Kernel Token Snapshot returned by NtQueryInformationToken (0x6D)
struct MicaTokenSnapshot {
    uint32_t             tokenId{0u};
    uint32_t             ownerPid{0u};
    uint32_t             tokenType{MICA_TOKEN_PRIMARY};
    uint32_t             elevationType{MICA_TOKEN_ELEVATION_TYPE_FULL};
    uint32_t             isElevated{1u};
    uint32_t             isRestricted{0u};
    uint32_t             integrityRid{MICA_SECURITY_MANDATORY_SYSTEM_RID};
    uint32_t             groupCount{0u};
    uint32_t             restrictedSidCount{0u};
    uint32_t             grantedAccess{0u};
    uint64_t             privilegesPresent{0u};
    uint64_t             privilegesEnabled{0u};
    uint64_t             privilegesEnabledByDefault{0u};
    MicaSid              userSid{};
    MicaSid              primaryGroupSid{};
    MicaSidAndAttributes groups[MICA_TOKEN_MAX_GROUPS]{};
    MicaSid              restrictedSids[MICA_TOKEN_MAX_RESTRICTED_SIDS]{};
};
static_assert(sizeof(MicaTokenSnapshot) == 576);

// Syscall Request Structs (SSN 0x6C, 0x6D, 0x6E, 0x6F, 0x78, 0x79)

// SSN 0x6C: NtOpenProcessToken
struct MicaOpenTokenReq {
    uint64_t processHandle{0u}; // (HANDLE)-1 for current process, or target PID
    uint32_t desiredAccess{MICA_TOKEN_QUERY};
    uint32_t reserved{0u};
    uint64_t outTokenHandle{0u};
};
static_assert(sizeof(MicaOpenTokenReq) == 24);

// SSN 0x6D: NtQueryInformationToken
struct MicaQueryTokenReq {
    uint64_t tokenHandle{0u};
    uint32_t infoClass{MICA_TOKEN_INFO_MICA_SNAPSHOT};
    uint32_t bufLen{0u};
    uint64_t outBufVa{0u};
    uint32_t outReturnLen{0u};
    uint32_t reserved{0u};
};
static_assert(sizeof(MicaQueryTokenReq) == 32);

// SSN 0x6E: NtAdjustPrivilegesToken
struct MicaAdjustPrivilegesReq {
    uint64_t tokenHandle{0u};
    uint32_t disableAllPrivileges{0u};
    uint32_t privilegeCount{0u};
    MicaLuidAndAttributes privileges[16]{};
    uint32_t outNotAllAssigned{0u};
    uint32_t reserved{0u};
};
static_assert(sizeof(MicaAdjustPrivilegesReq) == 216);

// SSN 0x6F: NtFilterToken / NtDuplicateToken
struct MicaFilterTokenReq {
    uint64_t existingTokenHandle{0u};
    uint32_t flags{0u};         // MICA_FILTER_* flags
    uint32_t desiredAccess{MICA_TOKEN_ALL_ACCESS};
    uint32_t newTokenType{MICA_TOKEN_PRIMARY};
    uint32_t newIntegrityRid{MICA_SECURITY_MANDATORY_MEDIUM_RID};
    uint64_t privilegesToDeleteMask{0u};
    uint32_t disableSidCount{0u};
    uint32_t restrictedSidCount{0u};
    MicaSid  disableSids[4]{};
    MicaSid  restrictedSids[MICA_TOKEN_MAX_RESTRICTED_SIDS]{};
    uint64_t outNewTokenHandle{0u};
};
static_assert(sizeof(MicaFilterTokenReq) == 304);

// SSN 0x78: NtAccessCheck
struct MicaAccessCheckReq {
    uint64_t tokenHandle{0u};
    uint32_t desiredAccess{0u};
    uint32_t outGrantedAccess{0u};
    uint32_t outAccessStatus{0u};
    uint32_t reserved{0u};
    uint64_t securityDescriptorVa{0u}; // const MicaSecurityDescriptor*
};
static_assert(sizeof(MicaAccessCheckReq) == 32);

// SSN 0x79: NtQuerySecurityTelemetry
struct MicaSrmTelemetry {
    uint32_t activeTokens{0u};
    uint32_t activeTokenHandles{0u};
    uint64_t totalTokensCreated{0u};
    uint64_t totalTokensDestroyed{0u};
    uint64_t totalAccessChecks{0u};
    uint64_t totalAccessGrants{0u};
    uint64_t totalAccessDenials{0u};
    uint64_t totalPrivilegeChecks{0u};
    uint64_t totalPrivilegeDenials{0u};
    uint64_t totalMandatoryLabelDenials{0u};
};
static_assert(sizeof(MicaSrmTelemetry) == 72);

} // namespace micant::abi
