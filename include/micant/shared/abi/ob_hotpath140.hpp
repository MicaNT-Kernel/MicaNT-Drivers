// ============================================================================
// MicaNT: Milestone 140 — Pillar 6 (Object Manager, Sync, IPC & SRM)
//         True 100% Live Hot-Path Shared ABI
// (include/micant/shared/abi/ob_hotpath140.hpp)
//
// Description:
//   Canonical Ring-0 <-> Ring-3 <-> WDK Driver shared ABI for Milestone 140:
//     - Unified Kernel Object Namespace (\RPC Control, \KnownDlls, \??)
//     - Live SRM LowBox / AppContainer Token Creation & Child Enforcement
//     - True 2-Process Cross-CR3 Zero-Copy ALPC Physical Section Sharing
//     - Live Multi-Core Blocking WaitOnAddress / WakeByAddressSingle & All
//     - +8 Unique Ob/SRM WDK Exports (744 -> 752) + micadiag.sys Audit IOCTL
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// ============================================================================

#pragma once

#include <cstdint>

namespace micant::abi {

inline constexpr uint32_t MICA_M140_OBHP_MAGIC            = 0x3034314Du; // 'M140'
inline constexpr uint32_t MICA_M140_OBHP_VERSION          = 1u;
inline constexpr uint32_t MICA_IOCTL_DIAG_M140_OBHP_AUDIT = 0x002201F8u;

inline constexpr uint64_t MICA_ALPC_SEC_HANDLE_TAG        = 0x5E000000ULL;

inline constexpr uint64_t MICA_CAP_PACKAGE_STORAGE        = 0x00000001ULL;
inline constexpr uint64_t MICA_CAP_INTERNET_CLIENT        = 0x00000002ULL;
inline constexpr uint64_t MICA_CAP_SHARED_USER_DATA       = 0x00000004ULL;

inline constexpr uint32_t MICA_ALPC_SECVIEW_CLOSE_SECTION = 0x00000001u;

struct MicaCreateLowBoxToken140Req {
    uint64_t baseTokenHandle{0};
    uint64_t packageSidHash{0};
    uint64_t capabilityMask{0};
    uint64_t outLowBoxTokenHandle{0};
    uint32_t outIntegrityRid{0};
    uint32_t outIsLowBox{0};
    uint32_t outStatus{0};
    uint32_t reserved{0};
};
static_assert(sizeof(MicaCreateLowBoxToken140Req) == 48u, "MicaCreateLowBoxToken140Req ABI size");

struct MicaAlpcPortSection140Req {
    uint64_t portHandle{0};
    uint64_t sectionHandle{0};
    uint64_t sectionSize{0};
    uint64_t viewBaseVa{0};
    uint64_t outPhysAddr0{0};
    uint64_t outCr3Phys{0};
    uint32_t flags{0};
    uint32_t outStatus{0};
    uint32_t outViewPages{0};
    uint32_t reserved{0};
};
static_assert(sizeof(MicaAlpcPortSection140Req) == 64u, "MicaAlpcPortSection140Req ABI size");

struct MicaObHotPath140Telemetry {
    uint32_t magic{0};
    uint32_t version{0};
    uint32_t unifiedNamespaceReady{0};
    uint32_t knownDllEntries{0};
    uint32_t activeRpcControlPorts{0};
    uint32_t callerIsLowBox{0};
    uint32_t callerIntegrityRid{0};
    uint32_t wdkExportCount{0};
    uint64_t callerPackageSidHash{0};
    uint64_t callerCapabilityMask{0};
    uint64_t lowBoxTokensCreated{0};
    uint64_t lowBoxFileDenials{0};
    uint64_t lowBoxObDenials{0};
    uint64_t alpcSectionsCreated{0};
    uint64_t alpcSectionViewsMapped{0};
    uint64_t alpcSectionCrossCr3Maps{0};
    uint64_t alpcSectionViewsActive{0};
    uint64_t alpcSectionsActive{0};
    uint64_t addrWaitWakeSingles{0};
    uint64_t addrWaitWakeAlls{0};
    uint32_t apQueryCalls{0};
    uint32_t wdk752Calls{0};
};
static_assert(sizeof(MicaObHotPath140Telemetry) == 136u, "MicaObHotPath140Telemetry ABI size");

struct MicaM140WdkAuditReply {
    uint32_t magic{0};
    uint32_t version{0};
    uint32_t obAuditAndTempOk{0};
    uint32_t obSetSdOk{0};
    uint32_t seAccessCheckExOk{0};
    uint32_t seAuditHardLinkOk{0};
    uint32_t seClientSecurityExOk{0};
    uint32_t seQuerySetSdOk{0};
    uint32_t wdkCallCount{0};
    uint32_t wdkExportCount{0};
    uint64_t totalObHotPathOps{0};
    uint64_t reserved{0};
};
static_assert(sizeof(MicaM140WdkAuditReply) == 56u, "MicaM140WdkAuditReply ABI size");

} // namespace micant::abi
