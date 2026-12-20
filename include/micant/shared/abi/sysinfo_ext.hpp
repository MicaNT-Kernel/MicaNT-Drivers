#pragma once
/**
 * @file sysinfo_ext.hpp
 * @brief Clean-Room Windows NT x64 System Telemetry, Toolhelp32, PSAPI,
 *        Version Resources & 186-Export WDK Process/Processor Introspection ABI
 *        (Milestone 69).
 *
 * Shared cleanly across Ring-0 ntoskrnl.exe, micadiag.sys, ntdll.dll,
 * kernel32.dll, psapi.dll, version.dll, and MicaNT-Drivers (0-byte drift,
 * -ffreestanding -Wall -Wextra -Wpedantic -Werror).
 */

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_SYSINFO69_MAGIC                = 0x53493639u; // 'SI69'
inline constexpr uint32_t MICA_IOCTL_DIAG_SYSINFO69_WDK_AUDIT = 0x002200DCu;

// Authentic NtQuerySystemInformation (SSN 0x11) Information Classes (Milestone 69)
inline constexpr uint32_t MICA_SYSINFO_BASIC                  = 0x00u; // SystemBasicInformation (64 B)
inline constexpr uint32_t MICA_SYSINFO_TIMEOFDAY              = 0x03u; // SystemTimeOfDayInformation (48 B)
inline constexpr uint32_t MICA_SYSINFO_HANDLE_INFO            = 0x10u; // SystemHandleInformation summary (64 B)
inline constexpr uint32_t MICA_SYSINFO_PERF_COUNTERS          = 0x4Bu; // PERFORMANCE_INFORMATION (104 B)
inline constexpr uint32_t MICA_SYSINFO_PROCESS_LIST           = 0x4Cu; // MicaProcSnapEntry[] (96 B each)
inline constexpr uint32_t MICA_SYSINFO_THREAD_LIST            = 0x4Du; // MicaThreadSnapEntry[] (32 B each)

// Authentic NtQueryInformationProcess (SSN 0x19) Information Classes (Milestone 69)
inline constexpr uint32_t MICA_PROCESS_INFO_VM_COUNTERS       = 0x03u; // PROCESS_MEMORY_COUNTERS_EX (80 B)
inline constexpr uint32_t MICA_PROCESS_INFO_IMAGE_FILENAME    = 0x1Bu; // UTF-16LE ProcessImageFileName
inline constexpr uint32_t MICA_PROCESS_INFO_MODULES           = 0x4Du; // MicaProcModuleEntry[] (96 B each)

// Authentic Win64 SYSTEM_BASIC_INFORMATION (64 bytes)
struct MicaSystemBasicInfo {
    uint32_t reserved;
    uint32_t timerResolution;               // 100000 (10 ms / 100 Hz)
    uint32_t pageSize;                      // 4096
    uint32_t numberOfPhysicalPages;
    uint32_t lowestPhysicalPageNumber;
    uint32_t highestPhysicalPageNumber;
    uint32_t allocationGranularity;         // 65536
    uint32_t pad0;
    uint64_t minimumUserModeAddress;        // 0x0000000000010000
    uint64_t maximumUserModeAddress;        // 0x00007FFFFFFEFFFF
    uint64_t activeProcessorsAffinityMask;  // 0x0F (4 cores)
    uint8_t  numberOfProcessors;            // 4
    uint8_t  pad1[7];
};

// Authentic Win64 SYSTEM_TIMEOFDAY_INFORMATION (48 bytes)
struct MicaSystemTimeOfDayInfo {
    int64_t  bootTime;
    int64_t  currentTime;
    int64_t  timeZoneBias;
    uint32_t timeZoneId;
    uint32_t reserved;
    uint64_t bootTimeBias;
    uint64_t sleepTimeBias;
};

// System Handle Summary Snapshot (Class 16, 64 bytes)
struct MicaSystemHandleSnapshot {
    uint32_t magic;                 // MICA_SYSINFO69_MAGIC ('SI69')
    uint32_t totalOpenHandles;
    uint32_t obHandles;
    uint32_t pipeHandles;
    uint32_t alpcHandles;
    uint32_t socketHandles;
    uint32_t tokenHandles;
    uint32_t iocpHandles;
    uint32_t jobHandles;
    uint32_t activeProcesses;
    uint32_t activeThreads;
    uint32_t reserved[5];
};

// Binary-Exact Win64 PROCESS_MEMORY_COUNTERS_EX (80 bytes)
struct MicaProcessMemCounters {
    uint32_t cb;
    uint32_t pageFaultCount;
    uint64_t peakWorkingSetSize;
    uint64_t workingSetSize;
    uint64_t quotaPeakPagedPoolUsage;
    uint64_t quotaPagedPoolUsage;
    uint64_t quotaPeakNonPagedPoolUsage;
    uint64_t quotaNonPagedPoolUsage;
    uint64_t pagefileUsage;
    uint64_t peakPagefileUsage;
    uint64_t privateUsage;
};

// Binary-Exact Win64 PERFORMANCE_INFORMATION (104 bytes)
struct MicaPerformanceInfo {
    uint32_t cb;
    uint32_t pad0;
    uint64_t commitTotal;
    uint64_t commitLimit;
    uint64_t commitPeak;
    uint64_t physicalTotal;
    uint64_t physicalAvailable;
    uint64_t systemCache;
    uint64_t kernelTotal;
    uint64_t kernelPaged;
    uint64_t kernelNonpaged;
    uint64_t pageSize;
    uint32_t handleCount;
    uint32_t processCount;
    uint32_t threadCount;
    uint32_t pad1;
};

// Live Ring-0 Process Snapshot Entry (Class 0x4C, 96 bytes)
struct MicaProcSnapEntry {
    uint32_t pid;
    uint32_t parentPid;
    uint32_t threadCount;
    int32_t  basePriority;
    uint32_t sessionId;
    uint32_t moduleCount;
    uint64_t workingSetBytes;
    char     imageName[64];
};

// Live Ring-0 Thread Snapshot Entry (Class 0x4D, 32 bytes)
struct MicaThreadSnapEntry {
    uint32_t tid;
    uint32_t ownerPid;
    int32_t  basePriority;
    int32_t  deltaPriority;
    uint32_t coreApicId;
    uint32_t state;
    uint64_t reserved;
};

// Live Ring-0 Process Module Entry (ProcessInfo Class 0x4D, 96 bytes)
struct MicaProcModuleEntry {
    uint64_t baseVa;
    uint32_t sizeOfImage;
    uint32_t flags;             // Bit 0 = main EXE
    uint64_t entryPointVa;
    uint64_t reserved;
    char     moduleName[64];
};

// SSN 0xFD: NtQuerySysInfo69Telemetry Snapshot (96 bytes)
struct MicaSysInfo69Telemetry {
    uint32_t magic;                     // MICA_SYSINFO69_MAGIC ('SI69')
    uint32_t sysBasicQueries;
    uint32_t sysTimeOfDayQueries;
    uint32_t sysHandleQueries;
    uint32_t sysPerfCounterQueries;
    uint32_t procListQueries;
    uint32_t threadListQueries;
    uint32_t procVmQueries;
    uint32_t procModuleQueries;
    uint32_t procImageNameQueries;
    uint32_t wdkProcInfoCalls;
    uint32_t wdkExportCount;            // 186
    uint32_t reserved[12];
};

// IOCTL 0x002200DC: Milestone 69 186-Export WDK Audit Reply (micadiag.sys, 182 IAT imports) (64 bytes)
struct MicaSysInfo69WdkAuditReply {
    uint32_t magic;                     // MICA_SYSINFO69_MAGIC ('SI69')
    uint32_t exportsTested;             // 6
    uint32_t maxProcessors;             // 4 (KeQueryMaximumProcessorCountEx)
    uint32_t callerPid;                 // exact caller PID via PsGetProcessId(IoGetCurrentProcess())
    uint32_t lookupPidOk;               // 1 (PsLookupProcessByProcessId == IoGetCurrentProcess())
    uint32_t derefOk;                   // 1 (ObDereferenceObject -> activeRefs == 0)
    uint32_t rtlVerBuild;               // 26100 (RtlGetVersion)
    uint32_t imageNameOk;               // 1 (PsGetProcessImageFileName)
    uint32_t wdkTotalExports;           // 186
    char     imageName[24];             // truncated live PsGetProcessImageFileName
    uint32_t reserved;
};

static_assert(sizeof(MicaSystemBasicInfo) == 64, "MicaSystemBasicInfo ABI mismatch");
static_assert(sizeof(MicaSystemTimeOfDayInfo) == 48, "MicaSystemTimeOfDayInfo ABI mismatch");
static_assert(sizeof(MicaSystemHandleSnapshot) == 64, "MicaSystemHandleSnapshot ABI mismatch");
static_assert(sizeof(MicaProcessMemCounters) == 80, "MicaProcessMemCounters ABI mismatch");
static_assert(sizeof(MicaPerformanceInfo) == 104, "MicaPerformanceInfo ABI mismatch");
static_assert(sizeof(MicaProcSnapEntry) == 96, "MicaProcSnapEntry ABI mismatch");
static_assert(sizeof(MicaThreadSnapEntry) == 32, "MicaThreadSnapEntry ABI mismatch");
static_assert(sizeof(MicaProcModuleEntry) == 96, "MicaProcModuleEntry ABI mismatch");
static_assert(sizeof(MicaSysInfo69Telemetry) == 96, "MicaSysInfo69Telemetry ABI mismatch");
static_assert(sizeof(MicaSysInfo69WdkAuditReply) == 64, "MicaSysInfo69WdkAuditReply ABI mismatch");

} // namespace micant::abi
