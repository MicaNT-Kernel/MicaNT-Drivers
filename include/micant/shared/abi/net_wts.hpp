#pragma once
/**
 * @file net_wts.hpp
 * @brief Clean-Room Windows NT x64 Sovereign netapi32.dll (LAN Manager) &
 *        wtsapi32.dll (Terminal Services / Sessions) Ring-0 ABI + Landmark
 *        232-Export WDK Rundown Protection ABI (Milestone 75).
 *
 * 100% self-contained (<cstdint> & <cstddef> only) for zero-drift sharing across
 * ntoskrnl.exe, micadiag.sys, ntdll.dll, kernel32.dll, netapi32.dll, wtsapi32.dll,
 * and standalone MicaNT-Drivers (-ffreestanding -Wall -Wextra -Wpedantic -Werror).
 */

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_NET_WTS75_MAGIC                = 0x4E573735u; // 'NW75'
inline constexpr uint32_t MICA_IOCTL_DIAG_NETWTS75_WDK_AUDIT  = 0x002200F4u;
inline constexpr uint64_t MICA_WTS_SERVER_HANDLE_TAG          = 0x64000000ULL;

// Canonical Windows WTS_CONNECTSTATE_CLASS values
inline constexpr uint32_t MICA_WTS_STATE_ACTIVE       = 0u;
inline constexpr uint32_t MICA_WTS_STATE_CONNECTED    = 1u;
inline constexpr uint32_t MICA_WTS_STATE_DISCONNECTED = 4u;
inline constexpr uint32_t MICA_WTS_STATE_LISTEN       = 6u;
inline constexpr uint32_t MICA_WTS_CURRENT_SESSION    = 0xFFFFFFFFu;

// Canonical Windows LAN Manager status codes (lmerr.h)
inline constexpr uint32_t MICA_NERR_SUCCESS           = 0u;
inline constexpr uint32_t MICA_NERR_GROUP_NOT_FOUND   = 2220u;
inline constexpr uint32_t MICA_NERR_USER_NOT_FOUND    = 2221u;
inline constexpr uint32_t MICA_NERR_GROUP_EXISTS      = 2223u;
inline constexpr uint32_t MICA_NERR_USER_EXISTS       = 2224u;
inline constexpr uint32_t MICA_NERR_NET_NAME_NOT_FOUND = 2310u;
inline constexpr uint32_t MICA_NERR_DUPLICATE_SHARE   = 2118u;

// Canonical Windows LAN Manager flags
inline constexpr uint32_t MICA_LM_PLATFORM_ID_NT      = 500u;
inline constexpr uint32_t MICA_LM_SV_TYPE_WORKSTATION = 0x00000001u;
inline constexpr uint32_t MICA_LM_SV_TYPE_SERVER      = 0x00000002u;
inline constexpr uint32_t MICA_LM_SV_TYPE_NT          = 0x00001000u;
inline constexpr uint32_t MICA_LM_USER_PRIV_GUEST     = 0u;
inline constexpr uint32_t MICA_LM_USER_PRIV_USER      = 1u;
inline constexpr uint32_t MICA_LM_USER_PRIV_ADMIN     = 2u;
inline constexpr uint32_t MICA_LM_UF_SCRIPT           = 0x00000001u;
inline constexpr uint32_t MICA_LM_UF_NORMAL_ACCOUNT   = 0x00000200u;
inline constexpr uint32_t MICA_LM_UF_DONT_EXPIRE_PWD  = 0x00010000u;
inline constexpr uint32_t MICA_LM_STYPE_DISKTREE      = 0x00000000u;
inline constexpr uint32_t MICA_LM_STYPE_IPC           = 0x00000003u;
inline constexpr uint32_t MICA_LM_STYPE_SPECIAL       = 0x80000000u;

// SSN 0x106: NtNetWtsOpMica Operation Codes
inline constexpr uint32_t MICA_NW_OP_WTS_OPEN_SERVER      = 1u;
inline constexpr uint32_t MICA_NW_OP_WTS_CLOSE_SERVER     = 2u;
inline constexpr uint32_t MICA_NW_OP_WTS_ENUM_SESSIONS    = 3u;
inline constexpr uint32_t MICA_NW_OP_WTS_QUERY_SESSION    = 4u;
inline constexpr uint32_t MICA_NW_OP_WTS_PID_TO_SESSION   = 5u;
inline constexpr uint32_t MICA_NW_OP_LM_ENUM_USERS        = 6u;
inline constexpr uint32_t MICA_NW_OP_LM_GET_USER          = 7u;
inline constexpr uint32_t MICA_NW_OP_LM_ADD_USER          = 8u;
inline constexpr uint32_t MICA_NW_OP_LM_DEL_USER          = 9u;
inline constexpr uint32_t MICA_NW_OP_LM_ENUM_GROUPS       = 10u;
inline constexpr uint32_t MICA_NW_OP_LM_ADD_GROUP         = 11u;
inline constexpr uint32_t MICA_NW_OP_LM_DEL_GROUP         = 12u;
inline constexpr uint32_t MICA_NW_OP_LM_ENUM_USER_GROUPS  = 13u;
inline constexpr uint32_t MICA_NW_OP_LM_ENUM_SHARES       = 14u;
inline constexpr uint32_t MICA_NW_OP_LM_GET_SHARE         = 15u;
inline constexpr uint32_t MICA_NW_OP_LM_ADD_SHARE         = 16u;
inline constexpr uint32_t MICA_NW_OP_LM_DEL_SHARE         = 17u;
inline constexpr uint32_t MICA_NW_OP_LM_SERVER_INFO       = 18u;

// Binary-exact Windows x64 EX_RUNDOWN_REF (8 bytes: bit 0 = EX_RUNDOWN_ACTIVE, bits 1..63 = active ref count)
struct MicaExRundownRef {
    uint64_t count;
};

struct MicaWtsSessionRecord {
    uint32_t sessionId;
    uint32_t state;
    uint32_t clientProtocolType; // 0 = Console, 2 = RDP
    uint32_t activeProcessCount;
    char     winStationName[24];
    char     userName[32];
    char     domainName[24];
    char     clientName[24];
    uint32_t reserved[2];
};

struct MicaLmUserRecord {
    uint32_t privLevel;          // 0=Guest, 1=User, 2=Admin
    uint32_t flags;              // UF_*
    uint32_t passwordAge;
    uint32_t rid;
    char     name[32];
    char     fullName[32];
    char     comment[48];
    char     homeDir[32];
};

struct MicaLmGroupRecord {
    uint32_t rid;
    uint32_t memberCount;
    uint32_t reserved[2];
    char     name[32];
    char     comment[80];
};

struct MicaLmShareRecord {
    uint32_t shareType;          // STYPE_*
    uint32_t permissions;
    uint32_t maxUses;
    uint32_t currentUses;
    char     netName[32];
    char     remark[48];
    char     path[64];
};

struct MicaLmServerInfo {
    uint32_t platformId;         // 500 (PLATFORM_ID_NT)
    uint32_t verMajor;           // 10
    uint32_t verMinor;           // 0
    uint32_t serverType;         // SV_TYPE_WORKSTATION | SV_TYPE_SERVER | SV_TYPE_NT
    uint32_t loggedOnUsers;
    uint32_t reserved[3];
    char     computerName[32];
    char     lanGroup[32];
    char     comment[64];
    char     lanRoot[32];
};

struct MicaNetWtsOpReq {
    uint32_t op;
    uint32_t status;
    uint64_t handle;
    uint32_t param1;
    uint32_t param2;
    uint64_t outBufVa;
    uint32_t outBufBytes;
    uint32_t outCount;
    uint32_t totalCount;
    uint32_t flags;
    char     name[32];
    char     text1[48];
    char     text2[64];
    uint32_t extra[16];
};

// SSN 0x107: NtQueryNetWts75Telemetry Snapshot (96 bytes)
struct MicaNetWts75Telemetry {
    uint32_t magic;                   // MICA_NET_WTS75_MAGIC ('NW75')
    uint32_t wtsSessionsTotal;        // 3 pre-seeded NT sessions (0 Services, 1 Console, 65536 RDP-Tcp)
    uint32_t wtsHandlesOpened;        // Cumulative WTS server handles opened
    uint32_t wtsHandlesActive;        // Currently open WTS server handles (0 on zero-leak)
    uint32_t wtsHandlesAutoReclaimed; // WTS handles reclaimed on process exit/crash
    uint32_t wtsQueriesTotal;         // Cumulative WTS session/PID queries
    uint32_t lmUsersCount;            // Active local user accounts
    uint32_t lmGroupsCount;           // Active local groups
    uint32_t lmSharesCount;           // Active network shares
    uint32_t lmCrudOpsTotal;          // Cumulative LM user/group/share add/del/enum ops
    uint32_t apNetWtsCalls;           // Cumulative SSN 0x106/0x107 calls served directly on AP cores
    uint32_t wdkNetWtsCalls;          // Cumulative calls to M75 WDK exports
    uint32_t wdkExportCount;          // 232
    uint32_t knownDllCount;           // 30
    uint32_t reserved[10];
};

// IOCTL 0x002200F4: Milestone 75 Landmark 232-Export WDK Rundown & Unicode Audit (64 bytes)
struct MicaNetWts75WdkAuditReply {
    uint32_t magic;                   // MICA_NET_WTS75_MAGIC ('NW75')
    uint32_t exportsTested;           // 8
    uint32_t rundownWaitOk;           // 1 (BSP waited while AP Core 2 DPC released 2 rundown refs)
    uint32_t rundownRejectAfterOk;    // 1 (ExAcquireRundownProtection returns 0 after rundown)
    uint32_t rundownReinitOk;         // 1 (ExReInitializeRundownProtection allows re-acquire + release)
    uint32_t rundownReleaseApicId;    // Physical AP core ID that released rundown ref (non-zero!)
    uint32_t rtlCreateUniOk;          // 1 (RtlCreateUnicodeString + RtlFreeUnicodeString 0-leak)
    uint32_t rtlCopyUniOk;            // 1 (RtlCopyUnicodeString exact + truncation guard)
    uint32_t rtlUpcaseUniOk;          // 1 (RtlUpcaseUnicodeString alloc & in-place uppercase verify)
    uint32_t wdkTotalExports;         // 232
    uint32_t reserved[6];
};

static_assert(sizeof(MicaExRundownRef) == 8, "MicaExRundownRef ABI mismatch");
static_assert(sizeof(MicaWtsSessionRecord) == 128, "MicaWtsSessionRecord ABI mismatch");
static_assert(sizeof(MicaLmUserRecord) == 160, "MicaLmUserRecord ABI mismatch");
static_assert(sizeof(MicaLmGroupRecord) == 128, "MicaLmGroupRecord ABI mismatch");
static_assert(sizeof(MicaLmShareRecord) == 160, "MicaLmShareRecord ABI mismatch");
static_assert(sizeof(MicaLmServerInfo) == 192, "MicaLmServerInfo ABI mismatch");
static_assert(sizeof(MicaNetWtsOpReq) == 256, "MicaNetWtsOpReq ABI mismatch");
static_assert(sizeof(MicaNetWts75Telemetry) == 96, "MicaNetWts75Telemetry ABI mismatch");
static_assert(sizeof(MicaNetWts75WdkAuditReply) == 64, "MicaNetWts75WdkAuditReply ABI mismatch");

} // namespace micant::abi
