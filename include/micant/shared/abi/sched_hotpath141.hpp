// ============================================================================
// MicaNT: Milestone 141 — Pillar 4 (Kernel Scheduler & SMP)
//         True 100% Live Hot-Path Shared ABI
// (include/micant/shared/abi/sched_hotpath141.hpp)
//
// Description:
//   Canonical Ring-0 <-> Ring-3 <-> WDK Driver shared ABI for Milestone 141:
//     - Live Per-Core MCS Queued Spinlock on BareMetalCr3ProcessManager
//     - Live Mutex Priority Inheritance Protocol (PIP) Donation & Restore
//     - Live 4-Core Ring-3 Windows 10/11 CPU Sets Placement & Migration
//     - Live Balance Set Manager Anti-Starvation & NUMA-Aware Work Stealing
//     - +8 Unique Scheduler WDK Exports (752 -> 760) + micadiag.sys Audit IOCTL
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// ============================================================================

#pragma once

#include <cstdint>

namespace micant::abi {

inline constexpr uint32_t MICA_M141_SCHEDHP_MAGIC            = 0x3134314Du; // 'M141'
inline constexpr uint32_t MICA_M141_SCHEDHP_VERSION          = 1u;
inline constexpr uint32_t MICA_IOCTL_DIAG_M141_SCHEDHP_AUDIT = 0x002201FCu;

struct MicaSchedHotPath141Telemetry {
    uint32_t magic{0};
    uint32_t version{0};
    uint32_t onlineCores{0};
    uint32_t callerCoreIdx{0};
    int32_t  callerBasePriority{0};
    int32_t  callerDynamicPriority{0};
    uint32_t callerPipActive{0};
    uint32_t wdkExportCount{0};
    uint64_t callerCpuSetMask{0};
    uint64_t mcsSchedAcquisitions{0};
    uint64_t mcsSchedContended{0};
    uint64_t pipDonationsTotal{0};
    uint64_t pipRestoresTotal{0};
    uint64_t balanceSetScans{0};
    uint64_t starvationBoosts{0};
    uint64_t workStealMigrations{0};
    uint64_t numaLocalDispatches{0};
    uint64_t cpuSetDispatches{0};
    uint64_t lapicPreemptionsTotal{0};
    uint32_t apQueryCalls{0};
    uint32_t wdk760Calls{0};
};
static_assert(sizeof(MicaSchedHotPath141Telemetry) == 128u, "MicaSchedHotPath141Telemetry ABI size");

struct MicaM141WdkAuditReply {
    uint32_t magic{0};
    uint32_t version{0};
    uint32_t setQueryPrioOk{0};
    uint32_t unbiasedTimeOk{0};
    uint32_t idealTimerBoostOk{0};
    uint32_t mutantStateRelOk{0};
    uint32_t wdkCallCount{0};
    uint32_t wdkExportCount{0};
    uint64_t lastUnbiased100ns{0};
    uint64_t totalSchedMcsAcqs{0};
    uint64_t reserved{0};
};
static_assert(sizeof(MicaM141WdkAuditReply) == 56u, "MicaM141WdkAuditReply ABI size");

} // namespace micant::abi
