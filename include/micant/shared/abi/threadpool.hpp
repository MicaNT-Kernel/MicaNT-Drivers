#pragma once
/**
 * @file threadpool.hpp
 * @brief Clean-Room Windows NT x64 Multi-Core Threading, Per-Thread Static .tls,
 *        Vista/10/11 Thread Pool & 166-Export WDK ABI Contracts (Milestone 66).
 *
 * Shared cleanly across Ring-0 ntoskrnl.exe, ntdll.dll, kernel32.dll, micadiag.sys,
 * and MicaNT-Drivers (0-byte drift, -ffreestanding -Wall -Wextra -Wpedantic -Werror).
 */

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_MT_TELEMETRY_MAGIC     = 0x4D543636u; // 'MT66'
inline constexpr uint32_t MICA_MAX_SMP_THREAD_SLOTS   = 32u;

// SSN 0xF8: NtQueryMtThreadTelemetry
struct MicaMtThreadTelemetry {
    uint32_t magic;                  // MICA_MT_TELEMETRY_MAGIC ('MT66')
    uint32_t maxSmpThreadSlots;      // 32
    uint32_t totalThreadsDispatched; // Total Ring-3 threads dispatched to APs
    uint32_t totalThreadsQueued;     // Total Ring-3 threads queued via ReadyQueued when APs busy
    uint32_t totalThreadsCompleted;  // Total Ring-3 threads cleanly terminated
    uint32_t activeThreadsNow;       // Currently active/queued Ring-3 AP threads (0 at idle!)
    uint32_t perThreadTlsClones;     // Total per-thread PE32+ .tls templates cloned into TEB+0x58
    uint32_t apVmAllocs;             // NtAllocateVirtualMemory calls serviced on AP Cores 1..3
    uint32_t apVmFrees;              // NtFreeVirtualMemory calls serviced on AP Cores 1..3
    uint32_t apPipeWrites;           // NtWriteFile pipe writes serviced on AP Cores 1..3
    uint32_t apNestedThreadCreates;  // NtCreateThreadEx calls invoked directly from AP Cores 1..3
    uint32_t wdkExportCount;         // 166
    uint32_t reserved[12];
};

// IOCTL 0x002200D0: Milestone 66 166-Export WDK Audit Reply (micadiag.sys, 162 IAT imports)
inline constexpr uint32_t MICA_IOCTL_DIAG_MT_WDK_AUDIT = 0x002200D0u;

struct MicaMtWdkAuditReply {
    uint32_t magic;                  // 0x4D543636 ('MT66')
    uint32_t exportsTested;          // 8 (KeInitSpinLock/KeInitDpc/IoGetCurrProc/PsGetCurrPid/Tid/RtlUnicode*2/RtlEqualMem)
    uint32_t spinLockOk;             // 1
    uint32_t dpcInitAndFireOk;       // 1
    uint32_t dpcFiredApicId;         // Hardware APIC ID where KeInitializeDpc routine executed
    uint32_t callerPidObserved;      // PsGetCurrentProcessId()
    uint32_t callerTidObserved;      // PsGetCurrentThreadId()
    uint32_t currentProcNonNull;     // IoGetCurrentProcess() != nullptr
    uint32_t rtlUnicodeOk;           // RtlInitUnicodeString + RtlCompareUnicodeString (eq/lt/gt/case-insensitive)
    uint32_t rtlEqualMemoryOk;       // RtlEqualMemory (equal + mismatch)
    uint32_t wdkTotalExports;        // 166
    uint32_t reserved[5];
};

static_assert(sizeof(MicaMtThreadTelemetry) == 96, "MicaMtThreadTelemetry ABI mismatch");
static_assert(sizeof(MicaMtWdkAuditReply) == 64, "MicaMtWdkAuditReply ABI mismatch");

} // namespace micant::abi
