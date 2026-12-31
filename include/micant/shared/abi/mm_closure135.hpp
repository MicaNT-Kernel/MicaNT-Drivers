// ============================================================================
// MicaNT: Milestone 135 — Pillar 5: Memory Manager & HMB 100% Parity Closure
//         (Windows 10/11 SMKM Virtual Memory Compression Store backed by HMB 2.0,
//          Memory Partitions [NtCreatePartition / STATUS_COMMITMENT_LIMIT],
//          Hardware x86-64 MEM_WRITE_WATCH reading real CPU PTE_DIRTY Bit 6 + invlpg,
//          Address Windowing Extensions [AWE: Allocate/Map/FreeUserPhysicalPages]
//          with NUMA SRAT placement & dynamic VA-to-PFN window switching,
//          Kernel Pool Tag Accounting [ExQueryPoolTagUsage], MmSecureVirtualMemory,
//          MmLockPagableDataSection, MmCopyMemory, MmPrefetchPages & 712 WDK!)
// (include/micant/shared/abi/mm_closure135.hpp)
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// Shared across ntoskrnl.exe, micadiag.sys, ntdll.dll, kernel32.dll,
// and Win32 native tests.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M135_MM_MAGIC            = 0x4D4D3335u; // 'MM35'
inline constexpr uint32_t MICA_IOCTL_DIAG_M135_MM_AUDIT = 0x002201E4u;

// Authentic Windows NT STATUS_COMMITMENT_LIMIT
inline constexpr uint32_t MICA_MM135_STATUS_COMMITMENT_LIMIT = 0xC000012Du;

// MEM_WRITE_WATCH Flag (matches Win32 WRITE_WATCH_FLAG_RESET)
inline constexpr uint32_t MICA_WRITE_WATCH_FLAG_RESET   = 0x00000001u;

// SSN 0x17E (NtMmClosureControl135) Operation Codes
inline constexpr uint32_t MICA_MM135_OP_SMKM_COMPRESS_ROUNDTRIP = 1u; // HMB 2.0 SMKM compress/decompress 4 KiB page proof
inline constexpr uint32_t MICA_MM135_OP_PARTITION_QUOTA_TEST    = 2u; // Create NUMA Memory Partition + enforce STATUS_COMMITMENT_LIMIT
inline constexpr uint32_t MICA_MM135_OP_RESET_WRITE_WATCH       = 3u; // Clear hardware PTE_DIRTY (Bit 6) + invlpg across user range
inline constexpr uint32_t MICA_MM135_OP_GET_WRITE_WATCH         = 4u; // Read hardware PTE_DIRTY (Bit 6) mask across user range (+optional reset)
inline constexpr uint32_t MICA_MM135_OP_AWE_ALLOC_PAGES         = 5u; // AllocateUserPhysicalPages (NUMA-aware real physical PFNs!)
inline constexpr uint32_t MICA_MM135_OP_AWE_MAP_WINDOW          = 6u; // MapUserPhysicalPages (dynamically map/unmap AWE PFNs into user VA!)
inline constexpr uint32_t MICA_MM135_OP_AWE_FREE_PAGES          = 7u; // FreeUserPhysicalPages (0 PFN leaks!)
inline constexpr uint32_t MICA_MM135_OP_POOL_TAG_QUERY          = 8u; // ExQueryPoolTagUsage for a 4-byte ASCII pool tag

#pragma pack(push, 1)

struct MicaMm135OpReq {
    uint32_t op;            // MICA_MM135_OP_*
    uint32_t param1;        // pageCount / tag / startIdx
    uint32_t param2;        // flags / numaNode / mapCount
    uint32_t status;        // NTSTATUS
    uint64_t addrVa;        // User virtual address (WriteWatch / AWE window)
    uint64_t handle;        // AWE handle / Partition handle
    uint64_t outVal64;      // dirtyMask / aweHandle / compBytes / allocCount
    uint64_t outAux64;      // dirtyCount / rawBytes / freeCount
    uint64_t outExtra64;    // ratioX100 / firstPfnPhys / activeBytes
};
static_assert(sizeof(MicaMm135OpReq) == 56, "MicaMm135OpReq must be 56 bytes");

struct MicaMm135Telemetry {
    uint32_t magic;                     // 4: MICA_M135_MM_MAGIC ('MM35')

    // 1. Windows 10/11 HMB 2.0 SMKM Virtual Memory Compression Store (32 bytes -> 36)
    uint32_t smkmActive;                // 8
    uint32_t smkmStoresTotal;           // 12
    uint32_t smkmDecompressTotal;       // 16
    uint32_t smkmLastRawBytes;          // 20 (4096)
    uint32_t smkmLastCompBytes;         // 24 (< 1024)
    uint32_t smkmActiveSlots;           // 28 (0 when reclaimed)
    uint32_t smkmRatioX100;             // 32 (>= 200 -> >= 2.00x!)
    uint32_t smkmProofPassed;           // 36

    // 2. Windows 10/11 Memory Partitions [NtCreatePartition / NtManagePartition] (24 bytes -> 60)
    uint32_t partitionsActive;          // 40 (1 = System Partition)
    uint32_t partitionsCreatedTotal;    // 44
    uint32_t quotaRejectionsTotal;      // 48 (STATUS_COMMITMENT_LIMIT hits!)
    uint32_t partitionProofPassed;      // 52
    uint32_t systemPartitionMaxPages;   // 56
    uint32_t systemPartitionCommitPages;// 60

    // 3. Hardware x86-64 MEM_WRITE_WATCH [Real CPU PTE_DIRTY Bit 6 + invlpg] (20 bytes -> 80)
    uint32_t writeWatchResetsTotal;     // 64
    uint32_t writeWatchQueriesTotal;    // 68
    uint32_t writeWatchDirtyDetected;   // 72
    uint32_t writeWatchLastMask;        // 76
    uint32_t writeWatchHwPteDirtyOk;    // 80

    // 4. Address Windowing Extensions [AWE: Allocate/Map/FreeUserPhysicalPages] (24 bytes -> 104)
    uint32_t aweSetsActive;             // 84 (0 after free -> zero leak!)
    uint32_t awePfnsAllocatedTotal;     // 88
    uint32_t awePfnsFreedTotal;         // 92
    uint32_t awePfnsActive;             // 96 (0 after free -> zero leak!)
    uint32_t aweMapSwitchesTotal;       // 100
    uint32_t aweNumaNode1Allocs;        // 104

    // 5. Pool Tag Accounting, SecureVM, Pagable Locks, CopyMem & Prefetch (48 bytes -> 152)
    uint32_t poolTagsTracked;           // 108
    uint32_t poolTaggedAllocsTotal;     // 112
    uint32_t poolTaggedFreesTotal;      // 116
    uint32_t secureVmActive;            // 120 (0 after unsecure!)
    uint32_t secureVmOpsTotal;          // 124
    uint32_t pagableLocksActive;        // 128 (0 after unlock!)
    uint32_t pagableLocksTotal;         // 132
    uint32_t mmCopyMemOpsTotal;         // 136
    uint32_t mmPrefetchPagesTotal;      // 140
    uint32_t workingSetPagesLive;       // 144
    uint64_t freePfnPagesLive;          // 152

    // 6. WDK 712 & AP Concurrency Telemetry (8 bytes -> 160)
    uint32_t wdk712Calls;               // 156
    uint32_t apMm135Calls;              // 160
    uint32_t reservedTail[40];          // 320
};
static_assert(sizeof(MicaMm135Telemetry) == 320, "MicaMm135Telemetry must be 320 bytes");

struct MicaM135WdkAuditReply {
    uint32_t magic;                     // 4: MICA_M135_MM_MAGIC ('MM35')
    uint32_t statusCode;                // 8: 0 = all 8 WDK exports verified
    uint32_t secureVmOk;                // 12: MmSecureVirtualMemory + MmUnsecureVirtualMemory
    uint32_t pagableLockOk;             // 16: MmLockPagableDataSection + MmUnlockPagableImageSection
    uint32_t wsQueryOk;                 // 20: MmQueryWorkingSetInformation
    uint32_t poolTagOk;                 // 24: ExQueryPoolTagUsage
    uint32_t copyMemOk;                 // 28: MmCopyMemory
    uint32_t prefetchOk;                // 32: MmPrefetchPages
    uint32_t observedPoolTagAllocs;     // 36
    uint32_t observedWsPages;           // 40
    uint32_t copyBytesTransferred;      // 44
    uint32_t wdkCallCount;              // 48 (>= 8)
    uint32_t wdkExportCount;            // 52 (712)
    uint32_t reserved;                  // 56
    uint64_t observedFreePfns;          // 64
};
static_assert(sizeof(MicaM135WdkAuditReply) == 64, "MicaM135WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
