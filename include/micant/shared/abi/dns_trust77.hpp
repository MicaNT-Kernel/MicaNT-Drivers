#pragma once
/**
 * @file dns_trust77.hpp
 * @brief Clean-Room Windows NT x64 Sovereign dnsapi.dll (DNS Client Resolver &
 *        Cache) & wintrust.dll (Authenticode WinVerifyTrust & CryptCAT Catalog
 *        Engine) Ring-0 ABI + Landmark 248-Export WDK ABI (Milestone 77).
 *
 * 100% self-contained (<cstdint> & <cstddef> only) for zero-drift sharing across
 * ntoskrnl.exe, micadiag.sys, ntdll.dll, kernel32.dll, dnsapi.dll, wintrust.dll,
 * and standalone MicaNT-Drivers (-ffreestanding -Wall -Wextra -Wpedantic -Werror).
 */

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_DNS_TRUST77_MAGIC                = 0x44543737u; // 'DT77'
inline constexpr uint32_t MICA_IOCTL_DIAG_DNSTRUST77_WDK_AUDIT  = 0x002200FCu;
// Disjoint per-PID HCATADMIN handle tag (0x68 — unused by all prior Ring-0 handle tags)
inline constexpr uint64_t MICA_CATADMIN_HANDLE_TAG              = 0x68000000ULL;

// Canonical Windows DNS Record Types (windns.h)
inline constexpr uint16_t MICA_DNS_TYPE_A     = 1u;
inline constexpr uint16_t MICA_DNS_TYPE_CNAME = 5u;
inline constexpr uint16_t MICA_DNS_TYPE_PTR   = 12u;
inline constexpr uint16_t MICA_DNS_TYPE_MX    = 15u;
inline constexpr uint16_t MICA_DNS_TYPE_TEXT  = 16u;
inline constexpr uint16_t MICA_DNS_TYPE_AAAA  = 28u;
inline constexpr uint16_t MICA_DNS_TYPE_SRV   = 33u;

// Canonical Windows DNS & Authenticode Status Codes
inline constexpr uint32_t MICA_DNS_ERROR_RCODE_NAME_ERROR = 9003u;
inline constexpr uint32_t MICA_DNS_INFO_NO_RECORDS        = 9501u;
inline constexpr uint32_t MICA_DNS_ERROR_NON_RFC_NAME     = 9556u;
inline constexpr uint32_t MICA_TRUST_E_NOSIGNATURE        = 0x800B0100u;
inline constexpr uint32_t MICA_TRUST_E_BAD_DIGEST         = 0x80096010u;

// Ring-0 NtDnsTrustOpMica (SSN 0x10A) operation codes
inline constexpr uint32_t MICA_DT_OP_DNS_QUERY             = 1u;
inline constexpr uint32_t MICA_DT_OP_DNS_CACHE_LIST        = 2u;
inline constexpr uint32_t MICA_DT_OP_DNS_CACHE_FLUSH       = 3u;
inline constexpr uint32_t MICA_DT_OP_DNS_CACHE_FLUSH_ENTRY = 4u;
inline constexpr uint32_t MICA_DT_OP_DNS_CACHE_ADD         = 5u;
inline constexpr uint32_t MICA_DT_OP_CAT_ACQUIRE           = 10u;
inline constexpr uint32_t MICA_DT_OP_CAT_RELEASE           = 11u;
inline constexpr uint32_t MICA_DT_OP_CAT_ENUM_BY_HASH      = 12u;
inline constexpr uint32_t MICA_DT_OP_WIN_VERIFY_FILE       = 13u;

struct MicaKGuardedMutex {
    int32_t  count;             // 1 = unlocked, 0 = locked
    uint32_t ownerTid;
    uint32_t contention;
    uint32_t specialApcDisable;
    uint32_t lockWord;
    uint32_t reserved[11];
};
static_assert(sizeof(MicaKGuardedMutex) == 64, "MicaKGuardedMutex must be 64 bytes");

#pragma pack(push, 1)

struct MicaDnsRecordEntry {
    uint16_t recordType;
    uint16_t priority;
    uint16_t weight;
    uint16_t port;
    uint32_t ttl;
    uint32_t flags;             // bit0 = built-in/hosts, bit1 = dynamic cache
    uint32_t ipv4;              // network byte order (in_addr)
    uint32_t reserved0;
    uint8_t  ipv6[16];
    char     name[64];
    char     target[88];
};
static_assert(sizeof(MicaDnsRecordEntry) == 192, "MicaDnsRecordEntry must be 192 bytes");

struct MicaDnsTrustOpReq {
    uint32_t op;
    uint32_t status;            // Win32/DNS/HRESULT result
    uint64_t handle;            // HCATADMIN handle (0x68000000 | slot)
    uint64_t outBufVa;
    uint32_t outBufBytes;
    uint32_t outCount;
    uint32_t totalCount;
    uint32_t flags;
    uint32_t param1;            // DNS wType / ttl / etc.
    uint32_t param2;            // ipv4 / port / etc.
    uint32_t hashLen;
    uint32_t reserved0;
    uint8_t  hash32[32];        // SHA-256 digest
    char     name[96];          // DNS hostname or file path
    char     extra[72];         // Target / catalog path / TXT payload
};
static_assert(sizeof(MicaDnsTrustOpReq) == 256, "MicaDnsTrustOpReq must be 256 bytes");

struct MicaDnsTrust77Telemetry {
    uint32_t magic;                      // MICA_DNS_TRUST77_MAGIC ('DT77')
    uint32_t dnsQueriesTotal;
    uint32_t dnsCacheHits;
    uint32_t dnsCacheEntriesActive;
    uint32_t dnsCacheFlushes;
    uint32_t catHandlesOpened;
    uint32_t catHandlesActive;
    uint32_t catHandlesAutoReclaimed;
    uint32_t trustVerifiesTotal;
    uint32_t trustVerifiesSucceeded;
    uint32_t trustVerifiesRejected;
    uint32_t catalogLookupsTotal;
    uint32_t apDnsTrustCalls;
    uint32_t wdkDnsTrustCalls;
    uint32_t wdkExportCount;             // 248
    uint32_t knownDllCount;              // 34
    uint32_t reserved[8];
};
static_assert(sizeof(MicaDnsTrust77Telemetry) == 96, "MicaDnsTrust77Telemetry must be 96 bytes");

struct MicaDnsTrust77WdkAuditReply {
    uint32_t magic;                      // MICA_DNS_TRUST77_MAGIC ('DT77')
    uint32_t wdkTotalExports;            // 248
    uint32_t gmutexInitAcqRelOk;
    uint32_t gmutexTryAcqBusyRejectOk;
    uint32_t gmutexApcDepthObserved;
    uint32_t semReadInitialState;
    uint32_t semReadAfterReleaseState;
    uint32_t ipv4AnsiFmtOk;
    uint32_t ipv4WideFmtOk;
    uint32_t ipv4ParseOk;
    uint32_t ipv4ParsedValue;
    uint32_t ipv4BadRejectOk;
    uint32_t reserved[4];
};
static_assert(sizeof(MicaDnsTrust77WdkAuditReply) == 64, "MicaDnsTrust77WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
