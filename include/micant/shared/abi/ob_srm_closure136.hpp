// ============================================================================
// MicaNT: Milestone 136 — Pillar 6: Object Manager, Synchronization, IPC & SRM
//         100% Parity Closure (Private Object Manager Namespaces + Boundary
//         Descriptors, 4-Core Contended EX_PUSH_LOCK / EX_RUNDOWN_REF /
//         KGUARDED_MUTEX, AppContainer / LowBox Tokens [S-1-15-2 / S-1-15-3],
//         Thread Token Impersonation [SeImpersonateClientEx] + SACL Audits,
//         ALPC Zero-Copy Section Views & Client Impersonation + 720 WDK!)
// (include/micant/shared/abi/ob_srm_closure136.hpp)
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// Shared across ntoskrnl.exe, micadiag.sys, ntdll.dll, kernel32.dll,
// and Win32 native tests.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M136_OBSRM_MAGIC            = 0x4F423336u; // 'OB36'
inline constexpr uint32_t MICA_IOCTL_DIAG_M136_OBSRM_AUDIT = 0x002201E8u;

// Authentic Windows NT Impersonation Levels (SECURITY_IMPERSONATION_LEVEL)
inline constexpr uint32_t MICA_SEC_ANONYMOUS      = 0u;
inline constexpr uint32_t MICA_SEC_IDENTIFICATION = 1u;
inline constexpr uint32_t MICA_SEC_IMPERSONATION  = 2u;
inline constexpr uint32_t MICA_SEC_DELEGATION     = 3u;

// SSN 0x180 (NtObSrmClosureControl136) Operation Codes
inline constexpr uint32_t MICA_OB136_OP_TEST_PRIVATE_NS    = 1u; // BoundaryDescriptor + SID-bound Private Namespace ALLOW/DENY proof
inline constexpr uint32_t MICA_OB136_OP_TEST_4CORE_SYNCS   = 2u; // 4-Core Contended EX_PUSH_LOCK + EX_RUNDOWN_REF + KGUARDED_MUTEX!
inline constexpr uint32_t MICA_OB136_OP_TEST_APPCONTAINER  = 3u; // LowBox Token (S-1-15-2 + S-1-15-3 capabilities) + SACL Audit ACEs!
inline constexpr uint32_t MICA_OB136_OP_TEST_IMPERSONATION = 4u; // SeImpersonateClientEx levels (Ident/Impers/Deleg) + RevertToSelf!
inline constexpr uint32_t MICA_OB136_OP_TEST_ALPC_SECTION  = 5u; // ALPC Zero-Copy Physical Section View + NtAlpcImpersonateClientOfPort!

#pragma pack(push, 1)

struct MicaObSrm136OpReq {
    uint32_t op;            // MICA_OB136_OP_*
    uint32_t param1;
    uint32_t param2;
    uint32_t status;        // NTSTATUS
    uint64_t outVal64;
    uint64_t outAux64;
    uint64_t outExtra64;
};
static_assert(sizeof(MicaObSrm136OpReq) == 40, "MicaObSrm136OpReq must be 40 bytes");

struct MicaObSrm136Telemetry {
    uint32_t magic;                     // 4: MICA_M136_OBSRM_MAGIC ('OB36')

    // 1. Private Object Manager Namespaces & Boundary Descriptors (24 bytes -> 28)
    uint32_t privateNsActive;           // 8  (0 after cleanup!)
    uint32_t privateNsCreatedTotal;     // 12
    uint32_t boundaryDescCreatedTotal;  // 16
    uint32_t privateNsAllowChecks;      // 20
    uint32_t privateNsDenyChecks;       // 24 (STATUS_ACCESS_DENIED to unauthorized tokens!)
    uint32_t privateNsProofPassed;      // 28

    // 2. 4-Core Contended EX_PUSH_LOCK, EX_RUNDOWN_REF & KGUARDED_MUTEX (40 bytes -> 68)
    uint32_t pushLockCoresMask;         // 32 (0x0000000F across all 4/4 physical cores!)
    uint32_t pushLockExclAcqTotal;      // 36
    uint32_t pushLockSharedAcqTotal;    // 40
    uint32_t pushLockExpectedCount;     // 44
    uint32_t pushLockObservedCount;     // 48
    uint32_t rundownExOpsTotal;         // 52
    uint32_t rundownBlocksAfterStop;    // 56 (Acquires blocked once EX_RUNDOWN_ACTIVE set!)
    uint32_t guardedMutexAcqTotal;      // 60
    uint32_t sync4CoreProofPassed;      // 64
    uint32_t obByNameLookupsTotal;      // 68

    // 3. AppContainer / LowBox Tokens, Capability SIDs, Impersonation & SACL Audits (36 bytes -> 104)
    uint32_t lowBoxTokensActive;        // 72 (0 after close!)
    uint32_t lowBoxTokensCreated;       // 76
    uint32_t capSidAllowCount;          // 80 (S-1-15-3-1 ALLOW!)
    uint32_t capSidDenyCount;           // 84 (Missing capability DENY!)
    uint32_t appContainerProofPassed;   // 88
    uint32_t impersonationsActive;      // 92 (0 after revert!)
    uint32_t impersonationsTotal;       // 96
    uint32_t saclAuditEventsTotal;      // 100
    uint32_t impersonationProofPassed;  // 104

    // 4. ALPC Zero-Copy Section Views & Client Impersonation (28 bytes -> 132)
    uint32_t alpcSectionViewsActive;    // 108 (0 after delete -> 0 PFN leaks!)
    uint32_t alpcSectionViewsTotal;     // 112
    uint32_t alpcZeroCopyBytesTotal;    // 116
    uint32_t alpcImpersonationsTotal;   // 120
    uint32_t alpcSectionProofPassed;    // 124
    uint64_t alpcLastZeroCopyFnv64;     // 132

    // 5. WDK 720 & AP Concurrency Telemetry (8 bytes -> 140)
    uint32_t wdk720Calls;               // 136
    uint32_t apObSrm136Calls;           // 140
    uint32_t reservedTail[45];          // 320
};
static_assert(sizeof(MicaObSrm136Telemetry) == 320, "MicaObSrm136Telemetry must be 320 bytes");

struct MicaM136WdkAuditReply {
    uint32_t magic;                     // 4: MICA_M136_OBSRM_MAGIC ('OB36')
    uint32_t statusCode;                // 8: 0 = all 8 WDK exports verified
    uint32_t impersonateOk;             // 12: SeImpersonateClientEx
    uint32_t queryNameOk;               // 16: ObQueryNameString
    uint32_t pushLockTryOk;             // 20: ExTryAcquirePushLockShared + ExTryAcquirePushLockExclusive
    uint32_t rundownExOk;               // 24: ExAcquireRundownProtectionEx + ExReleaseRundownProtectionEx
    uint32_t obByNameOk;                // 28: ObReferenceObjectByName + ObOpenObjectByName
    uint32_t observedNameLen;           // 32
    uint32_t observedPushMask;          // 36
    uint32_t observedSaclAudits;        // 40
    uint32_t wdkCallCount;              // 44 (>= 8)
    uint32_t wdkExportCount;            // 48 (720)
    uint32_t reserved[4];               // 64
};
static_assert(sizeof(MicaM136WdkAuditReply) == 64, "MicaM136WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
