// ============================================================================
// MicaNT: Milestone 138 — Pillar 5: Memory Manager & HMB 2.0 True 100% Live
//         Hot-Path Closure
//         (HMB 2.0 Tier-2 Byte-Level LZ77 Compression inside Live #PF Working-
//          Set Trim, Standard Win32 MEM_WRITE_WATCH + GetWriteWatch /
//          ResetWriteWatch on Real Hardware PTE_DIRTY Bit 6, Standard Win32 AWE
//          [MEM_PHYSICAL + Allocate/Map/FreeUserPhysicalPages] Bank-Switching,
//          Live Per-Process Memory Partition Quota & NUMA Enforcement inside
//          NtAllocateVirtualMemory/NtFreeVirtualMemory, Live Kernel Pool-Tag
//          Accounting inside BareMetalHmbKernelPool & 736-Export Unique WDK!)
// (include/micant/shared/abi/mm_hotpath138.hpp)
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// Shared across ntoskrnl.exe, micadiag.sys, ntdll.dll, kernel32.dll,
// and Win32 native tests.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M138_MMHP_MAGIC            = 0x4D313338u; // 'M138'
inline constexpr uint32_t MICA_IOCTL_DIAG_M138_MMHP_AUDIT = 0x002201F0u;

// Authentic Windows NT VirtualAlloc / WriteWatch / Partition Constants
inline constexpr uint32_t MICA_MEM_WRITE_WATCH            = 0x00200000u;
inline constexpr uint32_t MICA_MEM_PHYSICAL               = 0x00400000u;
inline constexpr uint32_t MICA_WW138_FLAG_RESET           = 0x00000001u;
inline constexpr uint32_t MICA_MM138_STATUS_COMMIT_LIMIT  = 0xC000012Du; // STATUS_COMMITMENT_LIMIT

// SSN 0x188 (NtMmPartitionControl138) Operations
inline constexpr uint32_t MICA_MM138_PART_CREATE          = 1u; // param1=maxCommitPages, param2=preferredNumaNode -> outVal64=partId
inline constexpr uint32_t MICA_MM138_PART_ATTACH_SELF     = 2u; // param1=partId
inline constexpr uint32_t MICA_MM138_PART_DETACH_SELF     = 3u; // detaches caller process
inline constexpr uint32_t MICA_MM138_PART_DESTROY         = 4u; // param1=partId
inline constexpr uint32_t MICA_MM138_PART_QUERY_VA_PHYS   = 5u; // inVal64=userVa -> outVal64=physAddr, outAux64=rawPte

#pragma pack(push, 1)

// SSN 0x183: NtGetWriteWatch
struct MicaWriteWatchReq {
    uint32_t flags;             // MICA_WRITE_WATCH_FLAG_RESET (1) or 0
    uint32_t status;            // NTSTATUS
    uint64_t baseAddress;       // User VA base
    uint64_t regionSize;        // Bytes
    uint64_t outAddressesPtr;   // Pointer to uint64_t[] array in user memory
    uint64_t inOutCount;        // In: max entries; Out: dirty pages returned
    uint32_t outGranularity;    // 4096
    uint32_t reserved;
};
static_assert(sizeof(MicaWriteWatchReq) == 48, "MicaWriteWatchReq must be 48 bytes");

// SSN 0x185 / 0x187: NtAllocateUserPhysicalPages / NtFreeUserPhysicalPages
struct MicaAweAllocReq {
    uint32_t preferredNode;     // 0xFFFFFFFF = default, 0 = Node 0, 1 = Node 1
    uint32_t status;            // NTSTATUS
    uint64_t inOutPageCount;    // In: requested pages; Out: allocated/freed pages
    uint64_t pfnArrayPtr;       // User pointer to uint64_t[] PFN numbers (phys >> 12)
    uint64_t reserved;
};
static_assert(sizeof(MicaAweAllocReq) == 32, "MicaAweAllocReq must be 32 bytes");

// SSN 0x186: NtMapUserPhysicalPages
struct MicaAweMapReq {
    uint64_t virtualAddress;    // User VA inside MEM_PHYSICAL VAD
    uint64_t numberOfPages;     // Page count to map/unmap
    uint64_t pfnArrayPtr;       // User pointer to uint64_t[] PFNs, or 0 to unmap!
    uint32_t status;            // NTSTATUS
    uint32_t mappedCount;
};
static_assert(sizeof(MicaAweMapReq) == 32, "MicaAweMapReq must be 32 bytes");

// SSN 0x188: NtMmPartitionControl138
struct MicaMmPartition138Req {
    uint32_t op;                // MICA_MM138_PART_*
    uint32_t param1;
    uint32_t param2;
    uint32_t status;
    uint64_t inVal64;
    uint64_t outVal64;
    uint64_t outAux64;
};
static_assert(sizeof(MicaMmPartition138Req) == 40, "MicaMmPartition138Req must be 40 bytes");

// SSN 0x189: NtQueryMmHotPath138
struct MicaMmHotPath138Telemetry {
    uint32_t magic;                     // 4:  'M138'
    // 1. Live HMB 2.0 Tier-2 LZ77 Byte Compression on Real #PF Trims (24 -> 28)
    uint64_t hmbLz77SwapOuts;           // 12
    uint64_t hmbLz77FaultIns;           // 20
    uint32_t hmbZSwapActiveSlots;       // 24
    uint32_t hmbLastLz77Bytes;          // 28

    // 2. Live Win32 MEM_WRITE_WATCH (GetWriteWatch / ResetWriteWatch) (16 -> 44)
    uint32_t wwQueriesTotal;            // 32
    uint32_t wwResetsTotal;             // 36
    uint32_t wwDirtyPagesReported;      // 40
    uint32_t wwLastDirtyCount;          // 44

    // 3. Live Win32 AWE (Allocate/Map/FreeUserPhysicalPages) (20 -> 64)
    uint32_t awePagesActive;            // 48 (0 after free -> zero leak!)
    uint32_t awePagesAllocatedTotal;    // 52
    uint32_t awePagesFreedTotal;        // 56
    uint32_t aweMapsTotal;              // 60
    uint32_t aweUnmapsTotal;            // 64

    // 4. Live Process Memory Partition Enforcement inside NtAllocateVirtualMemory (20 -> 84)
    uint32_t livePartitionsActive;      // 68 (0 after destroy!)
    uint32_t livePartitionsCreated;     // 72
    uint32_t liveQuotaRejections;       // 76 (real VirtualAlloc rejected!)
    uint32_t liveNumaNode1Allocs;       // 80
    uint32_t liveCommittedPagesNow;     // 84 (0 after free!)

    // 5. Live Kernel Pool-Tag Accounting inside BareMetalHmbKernelPool (24 -> 108)
    uint32_t livePoolTagTrackedCount;   // 88
    uint32_t livePoolTagM138Allocs;     // 92
    uint32_t livePoolTagM138Frees;      // 96
    uint64_t livePoolTagM138ActiveBytes;// 104 (0 after free!)
    uint32_t wdk736Calls;               // 108

    // 6. AP Concurrency & Padding (84 -> 192)
    uint32_t apMm138Calls;              // 112
    uint32_t reservedTail[20];          // 192
};
static_assert(sizeof(MicaMmHotPath138Telemetry) == 192, "MicaMmHotPath138Telemetry must be 192 bytes");

struct MicaM138WdkAuditReply {
    uint32_t magic;                     // 4:  'M138'
    uint32_t statusCode;                // 8:  0 = all 8 WDK exports + live pool tag verified
    uint32_t mdlBuildSysAddrOk;         // 12: MmBuildMdlForNonPagedPool + MmGetSystemAddressForMdlSafe
    uint32_t mdlAdvanceProtectOk;       // 16: MmAdvanceMdl + MmProtectMdlSystemAddress
    uint32_t probeSelectedMapOk;        // 20: MmProbeAndLockSelectedPages + MmMapUserAddressesToPage
    uint32_t resetPagingWsExOk;         // 24: MmResetDriverPaging + MmQueryWorkingSetEx
    uint32_t livePoolTagM138Ok;         // 28: Real ExAllocatePoolWithTag('M138') -> ExQueryPoolTagUsage -> ExFreePoolWithTag!
    uint32_t observedM138Allocs;        // 32
    uint32_t observedM138Frees;         // 36
    uint32_t observedM138ActiveBytes;   // 40 (0!)
    uint32_t wdkCallCount;              // 44
    uint32_t wdkExportCount;            // 48 (736)
    uint32_t reserved[4];               // 64
};
static_assert(sizeof(MicaM138WdkAuditReply) == 64, "MicaM138WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
