#pragma once
/**
 * @file kernel_scale74.hpp
 * @brief Clean-Room Windows NT x64 Multi-TU Kernel Architecture, Dynamic PFN-Backed
 *        VAD/Pool/Section/Process/Handle Scaling & Landmark 224-Export WDK ABI
 *        (Milestone 74).
 *
 * 100% self-contained (<cstdint> & <cstddef> only) for zero-drift sharing across
 * all 7 freestanding ntoskrnl.exe translation units, micadiag.sys, ntdll.dll,
 * kernel32.dll, and standalone MicaNT-Drivers (-ffreestanding -Wall -Wextra
 * -Wpedantic -Werror).
 */

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_SCALE74_MAGIC                = 0x53433734u; // 'SC74'
inline constexpr uint32_t MICA_IOCTL_DIAG_SCALE74_WDK_AUDIT = 0x002200F0u;

// Expected bitmask across the 7 modular ntoskrnl.exe translation units:
//   bit 0: kernel/init/ntoskrnl.cpp      (Init / Boot / Core Router)
//   bit 1: kernel/ex/ex_telemetry_bm.cpp (Ex Telemetry & SysInfo)
//   bit 2: kernel/ke/ki_trap_irq_bm.cpp  (Ke Hardware Traps, Exceptions & IRQs)
//   bit 3: kernel/ke/ki_ap_syscall_bm.cpp(Ke Physical AP-Core SMP Syscall & Preempt)
//   bit 4: kernel/mm/mm_ob_syscall_bm.cpp(Mm/Ob/Sync/IPC/Cm/WoW64 Syscall Dispatch)
//   bit 5: kernel/io/io_syscall_bm.cpp   (Io/Driver/Storage/Net/Win32k/Audio/USB/FS Syscall Dispatch)
//   bit 6: kernel/se/se_syscall_bm.cpp   (Se/CNG/DPAPI/CI/Dbgk/ETW/SCM/EventLog/SSPI Syscall Dispatch)
inline constexpr uint32_t MICA_KERNEL_MODULAR_TU_COUNT      = 7u;
inline constexpr uint32_t MICA_KERNEL_MODULAR_TU_MASK       = 0x7Fu;

// SSN 0x105: NtQueryKernelScale74Telemetry Snapshot (96 bytes)
struct MicaKernelScale74Telemetry {
    uint32_t magic;                  // MICA_SCALE74_MAGIC ('SC74')
    uint32_t kernelTuCount;          // 7 linked freestanding ntoskrnl.exe TUs
    uint32_t singletonParityMask;    // 0x7F: all 7 TUs share exact singleton addresses
    uint32_t vadBaseCapacity;        // 64 inline VAD slots
    uint32_t vadMaxCapacity;         // 576 (64 inline + 8 PFN-backed overflow slabs * 64)
    uint32_t vadExtPagesActive;      // Currently active overflow VAD 4 KiB PFN pages
    uint32_t vadExtPagesPeak;        // High-water mark of overflow VAD 4 KiB PFN pages
    uint32_t vadExtPagesAllocTotal;  // Cumulative overflow VAD PFN pages allocated
    uint32_t vadExtPagesFreedTotal;  // Cumulative overflow VAD PFN pages reclaimed
    uint32_t procMaxSlots;           // 64 isolated CR3 process slots
    uint32_t fileHandleMaxSlots;     // 256 kernel file handle slots
    uint32_t sectionMaxSlots;        // 64 section objects
    uint32_t sectionMaxPages;        // 64 pages/section (256 KiB per section)
    uint32_t sectionMaxHandles;      // 128 section handles
    uint32_t sectionMaxViews;        // 128 section views
    uint32_t poolDynSlabsMax;        // 128 dynamic HMB expansion slab pages
    uint32_t poolBigMaxBytes;        // 2,097,152 (2 MiB contiguous big-pool max)
    uint32_t wdkScaleCalls;          // Cumulative calls to M74 WDK exports
    uint32_t wdkExportCount;         // 224
    uint32_t reserved[5];
};

// IOCTL 0x002200F0: Milestone 74 Landmark 224-Export WDK Audit Reply (micadiag.sys, 220 IAT imports) (64 bytes)
struct MicaScale74WdkAuditReply {
    uint32_t magic;                  // MICA_SCALE74_MAGIC ('SC74')
    uint32_t exportsTested;          // 8
    uint32_t poolZero512kOk;         // 1 (ExAllocatePoolZero 512 KiB > old 256 KiB cap + zero verify)
    uint32_t queryBlockSizeBytes;    // >= 524288 (ExQueryPoolBlockSize)
    uint32_t mdlAllocPagesOk;        // 1 (MmAllocatePagesForMdlEx 4 pages + MmGetSystemAddressForMdlSafe R/W)
    uint32_t mdlFreePagesOk;         // 1 (MmFreePagesFromMdl + IoFreeMdl 0-leak)
    uint32_t interruptTimeOk;        // 1 (KeQueryInterruptTimePrecise monotonic + QPC non-zero)
    uint32_t cycleTimeOk;            // 1 (KeQueryTotalCycleTimeThread monotonic non-zero)
    uint32_t popcntResult;           // 32 (RtlNumberOfSetBitsUlongPtr(0xAAAA5555F0F00F0FULL) == 32)
    uint32_t wdkTotalExports;        // 224
    uint32_t reserved[6];
};

static_assert(sizeof(MicaKernelScale74Telemetry) == 96, "MicaKernelScale74Telemetry ABI mismatch");
static_assert(sizeof(MicaScale74WdkAuditReply) == 64, "MicaScale74WdkAuditReply ABI mismatch");

} // namespace micant::abi
