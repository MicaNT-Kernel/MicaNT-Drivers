// ============================================================================
// MicaNT: Milestone 134 — Pillar 4: Kernel Scheduler & SMP 100% Parity Closure
//         (Windows 10/11 CPU Sets & SRAT NUMA Placement, KiBalanceSetManager
//          Anti-Starvation Priority Boost & Decay, Per-CPU Deferred Ready Queue
//          & Cross-NUMA Work Stealing, True 4-Core Hardware MCS Queued Spinlock
//          [KLOCK_QUEUE_HANDLE], Live KeSetCoalescableTimer Timer Coalescing,
//          4-Core Hardware RDTSC Cycle Accounting & 704-Export Unique WDK!)
// (include/micant/shared/abi/sched_closure134.hpp)
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// Shared across ntoskrnl.exe, micadiag.sys, ntdll.dll, kernel32.dll,
// and Win32 native tests.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M134_SCHED_MAGIC            = 0x53433334u; // 'SC34'
inline constexpr uint32_t MICA_IOCTL_DIAG_M134_SCHED_AUDIT = 0x002201E0u;

// SSN 0x17C (NtSchedClosureControl134) Operation Codes
inline constexpr uint32_t MICA_SCHED134_OP_SET_CPU_SETS       = 1u; // Set/verify Process Default & Thread Selected CPU Sets
inline constexpr uint32_t MICA_SCHED134_OP_BALANCE_STARVATION = 2u; // Run live KiBalanceSetManager boost (4 -> 15 -> 4) & cross-NUMA steal
inline constexpr uint32_t MICA_SCHED134_OP_RUN_4CORE_MCS      = 3u; // Run live 4-core simultaneous MCS queued spinlock contention stress!
inline constexpr uint32_t MICA_SCHED134_OP_TEST_COALESCE_TMR  = 4u; // Register 4 coalescable timers (20ms window) -> verify coalesced wakeup!
inline constexpr uint32_t MICA_SCHED134_OP_SAMPLE_4CORE_TSC   = 5u; // Broadcast 4-core IPI RDTSC hardware cycle sample across all 4 cores!

#pragma pack(push, 1)

struct MicaSched134OpReq {
    uint32_t op;            // MICA_SCHED134_OP_*
    uint32_t param1;
    uint32_t param2;
    uint32_t status;        // NTSTATUS
    uint64_t outVal64;
    uint64_t outAux64;
    uint64_t outExtra64;
};
static_assert(sizeof(MicaSched134OpReq) == 40, "MicaSched134OpReq must be 40 bytes");

struct MicaSched134Telemetry {
    uint32_t magic;                     // 4: MICA_M134_SCHED_MAGIC ('SC34')

    // 1. Windows 10/11 CPU Sets & ACPI SRAT NUMA Placement (40 bytes -> 44)
    uint32_t cpuSetCount;               // 8  (4 physical cores: IDs 0x100..0x103)
    uint32_t numaNodeCount;             // 12 (2 SRAT NUMA nodes!)
    uint32_t numaNode0Mask;             // 16 (0x00000003: Cores 0-1)
    uint32_t numaNode1Mask;             // 20 (0x0000000C: Cores 2-3)
    uint32_t callerProcCpuSetMask;      // 24
    uint32_t callerThreadCpuSetMask;    // 28
    uint32_t effectiveAffinityMask;     // 32
    uint32_t idealProcessor;            // 36
    uint32_t idealProcessorUpdates;     // 40
    uint32_t cpuSetUpdates;             // 44

    // 2. KiBalanceSetManager Anti-Starvation Boost & Cross-NUMA Work Stealing (32 bytes -> 76)
    uint32_t balanceSetBoostsTotal;     // 48
    uint32_t lastStarvedBasePrio;       // 52 (4)
    uint32_t lastStarvedBoostedPrio;    // 56 (15)
    uint32_t lastStarvedDecayedPrio;    // 60 (4)
    uint32_t balanceSetProofPassed;     // 64
    uint32_t deferredReadyProcessed;    // 68
    uint32_t workStealsTotal;           // 72
    uint32_t crossNumaStealsTotal;      // 76

    // 3. True 4-Core Hardware MCS Queued Spinlock [KLOCK_QUEUE_HANDLE] (32 bytes -> 108)
    uint32_t mcsContentionPassed;       // 80
    uint32_t mcsCoresMask;              // 84 (0x0000000F across all 4/4 cores!)
    uint32_t mcsTotalAcquisitions;      // 88 (>= 1000)
    uint32_t mcsContendedHandoffs;      // 92 (Direct cache-local FIFO handoffs!)
    uint32_t mcsExpectedCount;          // 96
    uint32_t mcsObservedCount;          // 100
    uint64_t mcsSharedCounter64;        // 108

    // 4. Timer Coalescing [KeSetCoalescableTimer] (24 bytes -> 132)
    uint32_t coalesceTimersRegistered;  // 112
    uint32_t coalescedGroupsCount;      // 116
    uint32_t coalesceWakeupsSaved;      // 120
    uint32_t coalesceLastTolerableMs;   // 124
    uint32_t coalesceProofPassed;       // 128
    uint32_t priorityChangesTotal;      // 132

    // 5. 4-Core Hardware RDTSC Cycle Accounting (56 bytes -> 188)
    uint32_t cycleCoresMask;            // 136 (0x0000000F!)
    uint32_t cycleSamplesTotal;         // 140
    uint64_t coreCycleTsc[4];           // 172 (Live hardware RDTSC from Cores 0..3!)
    uint64_t callerProcCycles;          // 180
    uint64_t idleTotalCycles;           // 188

    // 6. WDK 704 & AP Concurrency Telemetry (8 bytes -> 196)
    uint32_t wdk704Calls;               // 192
    uint32_t apSched134Calls;           // 196
    uint32_t reservedTail[31];          // 320
};
static_assert(sizeof(MicaSched134Telemetry) == 320, "MicaSched134Telemetry must be 320 bytes");

struct MicaM134WdkAuditReply {
    uint32_t magic;                     // 4: MICA_M134_SCHED_MAGIC ('SC34')
    uint32_t statusCode;                // 8: 0 = all 8 WDK exports verified
    uint32_t coalesceOk;                // 12: KeSetCoalescableTimer
    uint32_t topologyOk;                // 16: KeQueryLogicalProcessorRelationship
    uint32_t numaAffOk;                 // 20: KeQueryNodeActiveAffinity2
    uint32_t idealPrioOk;               // 24: KeSetIdealProcessorThreadEx + KeSetActualBasePriorityThread
    uint32_t mcsLockOk;                 // 28: KeAcquireInStackQueuedSpinLockAtDpcLevel + Release
    uint32_t cycleTimeOk;               // 32: KeQueryTotalCycleTimeProcess
    uint32_t node0Mask;                 // 36
    uint32_t node1Mask;                 // 40
    uint32_t logicalProcCount;          // 44
    uint32_t wdkCallCount;              // 48 (>= 8)
    uint32_t wdkExportCount;            // 52 (704)
    uint32_t reserved;                  // 56
    uint64_t procCycles;                // 64
};
static_assert(sizeof(MicaM134WdkAuditReply) == 64, "MicaM134WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
