// ============================================================================
// MicaNT: Sovereign Bare-Metal NT Memory Manager & Demand Paging Subsystem
// (mm_baremetal.hpp)
//
// Description:
//   Clean-room freestanding NT Memory Manager for Ring 0 bare-metal silicon.
//   Implements Dave Cutler's virtual memory architecture:
//   - Physical Page Frame Number (PFN) Database across 32 GB ECC DDR4 RAM
//   - Virtual Address Descriptors (VAD) tracking userland heap/stack allocations
//   - x86-64 4-Level Page Table walking and dynamic page insertion (PML4->PDPT->PD->PT)
//   - Vector 0x0E (#PF) Demand Paging Handler: automatic stack expansion & zero-fill on demand
//   - Fast System Calls: NtAllocateVirtualMemory (0x18/0x55), NtFreeVirtualMemory (0x1E/0x1B),
//     NtProtectVirtualMemory (0x50), NtQueryVirtualMemory (0x23)
//
// Clean-Room ISO C++23. Zero proprietary headers or decompiled code.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/ntdef.hpp"
#include "micant/shared/ntstatus.hpp"
#include "micant/km/executive/hmb_pagefile.hpp"

namespace micant::km::mm_baremetal {

// --- Canonical Memory Constants ---
inline constexpr size_t PAGE_SIZE_4KB     = 4096;
inline constexpr size_t PAGE_SHIFT_4KB    = 12;
inline constexpr size_t PAGE_MASK_4KB     = PAGE_SIZE_4KB - 1;
inline constexpr size_t PAGE_SIZE_2MB     = 2ULL * 1024ULL * 1024ULL;
inline constexpr size_t PAGE_SHIFT_2MB    = 21;
inline constexpr size_t PAGE_MASK_2MB     = PAGE_SIZE_2MB - 1;
inline constexpr size_t PAGES_PER_2MB     = PAGE_SIZE_2MB / PAGE_SIZE_4KB; // 512
inline constexpr size_t PAGE_SIZE_1GB     = 1024ULL * 1024ULL * 1024ULL;
inline constexpr size_t PAGE_SHIFT_1GB    = 30;
inline constexpr size_t PAGE_MASK_1GB     = PAGE_SIZE_1GB - 1;

// Virtual Memory Allocation Types (MEM_*)
inline constexpr uint32_t MEM_COMMIT      = 0x00001000;
inline constexpr uint32_t MEM_RESERVE     = 0x00002000;
inline constexpr uint32_t MEM_DECOMMIT    = 0x00004000;
inline constexpr uint32_t MEM_RELEASE     = 0x00008000;
inline constexpr uint32_t MEM_RESET       = 0x00080000;
inline constexpr uint32_t MEM_WRITE_WATCH = 0x00200000;
inline constexpr uint32_t MEM_PHYSICAL    = 0x00400000;
inline constexpr uint32_t MEM_LARGE_PAGES = 0x20000000;
inline constexpr uint32_t MEM_HUGE_1GB    = 0x40000000;
// Milestone 83: Windows 10/11 Extended VM Placeholder Flags
inline constexpr uint32_t MEM_COALESCE_PLACEHOLDERS = 0x00000001;
inline constexpr uint32_t MEM_PRESERVE_PLACEHOLDER  = 0x00000002;
inline constexpr uint32_t MEM_REPLACE_PLACEHOLDER   = 0x00004000;
inline constexpr uint32_t MEM_RESERVE_PLACEHOLDER   = 0x00040000;

// Memory Protection Flags (PAGE_*)
inline constexpr uint32_t PAGE_NOACCESS          = 0x01;
inline constexpr uint32_t PAGE_READONLY          = 0x02;
inline constexpr uint32_t PAGE_READWRITE         = 0x04;
inline constexpr uint32_t PAGE_WRITECOPY         = 0x08;
inline constexpr uint32_t PAGE_EXECUTE           = 0x10;
inline constexpr uint32_t PAGE_EXECUTE_READ      = 0x20;
inline constexpr uint32_t PAGE_EXECUTE_READWRITE = 0x40;
inline constexpr uint32_t PAGE_EXECUTE_WRITECOPY = 0x80;
inline constexpr uint32_t PAGE_GUARD             = 0x100;

// Hardware x86-64 PTE Bitmasks
inline constexpr uint64_t PTE_PRESENT     = 1ULL << 0;
inline constexpr uint64_t PTE_WRITABLE    = 1ULL << 1;
inline constexpr uint64_t PTE_USER        = 1ULL << 2;
inline constexpr uint64_t PTE_PWT         = 1ULL << 3;
inline constexpr uint64_t PTE_PCD         = 1ULL << 4;
inline constexpr uint64_t PTE_ACCESSED    = 1ULL << 5;
inline constexpr uint64_t PTE_DIRTY       = 1ULL << 6;
inline constexpr uint64_t PTE_LARGE_PAGE  = 1ULL << 7;
inline constexpr uint64_t PTE_PAT_4KB     = 1ULL << 7;  // 4 KiB PTE PAT bit (PAT=1, PCD=0, PWT=0 -> PAT4 = WC!)
inline constexpr uint64_t PDE_PAT_2MB     = 1ULL << 12; // 2 MiB PDE PAT bit (PAT=1, PCD=0, PWT=0 -> PAT4 = WC!)
inline constexpr uint32_t MMIO_CACHE_UC   = 0u;         // Uncacheable (PCD|PWT -> PAT3)
inline constexpr uint32_t MMIO_CACHE_WB   = 1u;         // Write-Back  (0       -> PAT0)
inline constexpr uint32_t MMIO_CACHE_WC   = 2u;         // Write-Combining (PAT -> PAT4)
inline constexpr uint64_t PTE_GLOBAL         = 1ULL << 8;
inline constexpr uint64_t PTE_SHARED_SECTION = 1ULL << 9;  // OS-available bit: PFN owned by NT Section Object Manager (never double-freed on PML4 teardown)
inline constexpr uint64_t PTE_COW            = 1ULL << 10; // OS-available bit: Hardware Copy-on-Write (P=1, W=0 -> #PF splits into private writable PFN)
inline constexpr uint64_t PTE_TRANSITION     = 1ULL << 11; // Software transition bit for HMB 2.0 swap
inline constexpr uint64_t PTE_GUARD          = 1ULL << 52; // OS-available high bit: One-shot PAGE_GUARD (P=0, backing PFN or DEMAND_ZERO preserved)
inline constexpr uint64_t PTE_DEMAND_ZERO    = 1ULL << 53; // OS-available high bit: Lazy MEM_COMMIT demand-zero page (P=0, 0 PFNs allocated until first touch)
inline constexpr uint64_t PTE_PINNED         = 1ULL << 54; // OS-available high bit: VirtualLock / MmProbeAndLockPages pinned page (immune to HMB WS trim)
inline constexpr uint64_t PTE_MODIFIED_LIST  = 1ULL << 55; // OS-available high bit: Page on NT Modified Page List (P=0, PFN intact -> 0-I/O soft-fault reclaim!)
inline constexpr uint64_t PTE_STANDBY_LIST   = 1ULL << 56; // OS-available high bit: Page on NT Standby Page List (P=0, backed by HMB + PFN intact -> 0-I/O hit!)
inline constexpr uint64_t PTE_NO_EXECUTE  = 1ULL << 63;
inline constexpr uint64_t PTE_PHYS_MASK   = 0x000FFFFFFFFFF000ULL;
inline constexpr uint64_t PTE_SLOT_MASK   = 0x00000000FFFFF000ULL;
inline constexpr uint32_t PTE_SLOT_SHIFT  = 12;

// User Address Space Boundaries
inline constexpr uint64_t USER_SPACE_MIN  = 0x0000000000010000ULL; // 64KB Null Allocation Trap
inline constexpr uint64_t USER_SPACE_MAX  = 0x00007FFFFFFFFFFFULL; // 128TB Canonical User Space Limit

// Physical Memory Allocator Pool Configuration
// Uses RAM between 128 MB (0x08000000) and 384 MB (0x18000000) = 256 MB dedicated dynamic pool
inline constexpr uint64_t PFN_POOL_PHYS_BASE = 0x08000000ULL;
inline constexpr size_t   PFN_POOL_PAGES     = 65536; // 65,536 pages * 4KB = 256 MB RAM
inline constexpr size_t   PFN_BITMAP_WORDS   = PFN_POOL_PAGES / 64; // 1,024 x 64-bit uint64_t words (8 KB)

// ============================================================================
// 1. Physical Page Frame Number (PFN) Allocator
//    Milestone 51/52: Dynamic Expandable Multi-Segment PFN DB (up to 24 x 128 MiB
//    dynamic UEFI segments + Base 256 MiB = 3.25 GiB 4 KiB PFN RAM) + Real ACPI
//    SRAT NUMA Node Allocation + Hardware 1 GiB Huge Page Arenas (PDPTE.PS=1) +
//    NT Free/Zeroed Page Lists & MiZeroPageThread!
// ============================================================================

struct SratNumaMemRange {
    uint64_t baseAddr{0};
    uint64_t length{0};
    uint32_t numaNode{0};
};

class BareMetalPfnAllocator {
public:
    static constexpr size_t   MAX_EXT_SEGMENTS     = 24;
    static constexpr size_t   EXT_SEG_PAGES        = 32768; // 128 MiB per dynamic segment
    static constexpr size_t   EXT_SEG_BITMAP_WORDS = EXT_SEG_PAGES / 64; // 512 qwords = exact 4 KiB page
    static constexpr size_t   EXT_SEG_LOCK_PAGES   = EXT_SEG_PAGES / PAGE_SIZE_4KB; // 8 x 4 KiB pages
    static constexpr uint64_t EXT_SEG_BYTES        = EXT_SEG_PAGES * PAGE_SIZE_4KB; // 0x08000000
    static constexpr size_t   MAX_HUGE_1GB         = 4;
    static constexpr size_t   MAX_NUMA_NODES       = 4;
    static constexpr size_t   PAGE_CACHE_CAP       = 64;
    static constexpr uint32_t NUMA_NO_PREF         = 0xFFFFFFFFu;

private:
    struct ExtPfnSegment {
        uint64_t  physBase{0};
        size_t    pageCount{0};
        uint64_t* bitmap{nullptr};                     // 1 x 4 KiB PFN page (512 qwords)
        uint8_t*  lockPages[EXT_SEG_LOCK_PAGES]{};     // 8 x 4 KiB PFN pages (32,768 bytes)
        size_t    allocatedPages{0};
        uint32_t  numaNode{0};
        uint64_t  lastSearchWord{0};
        bool      inUse{false};
    };

    struct HugePage1GbSlot {
        uint64_t physBase{0};
        uint32_t numaNode{0};
        bool     inUse{false};
        bool     allocated{false};
    };

    uint64_t m_bitmap[PFN_BITMAP_WORDS]{0};
    uint8_t  m_pfnLockCount[PFN_POOL_PAGES]{0}; // Per-PFN VirtualLock / MmProbeAndLockPages refcount
    size_t   m_allocatedPages{0};
    size_t   m_reservedUefiPages{0};
    size_t   m_lockedPages{0};
    size_t   m_largePages2Mb{0};
    uint64_t m_lastSearchWord{0};
    uint32_t m_baseNumaNode{0};
    volatile uint32_t m_lock{0};

    // Milestone 51: Dynamic Extended PFN Segments, 1 GiB Huge Pages & SRAT NUMA Accounting
    ExtPfnSegment   m_extSegs[MAX_EXT_SEGMENTS]{};
    size_t          m_extSegCount{0};
    HugePage1GbSlot m_huge1Gb[MAX_HUGE_1GB]{};
    size_t          m_huge1GbTotal{0};
    size_t          m_huge1GbActive{0};
    uint64_t        m_huge1GbAllocCount{0};
    uint64_t        m_huge1GbFreeCount{0};
    uint32_t        m_cpuSupports1Gb{0};
    uint32_t        m_numaNodeCount{1};
    uint64_t        m_numaNodeAllocs[MAX_NUMA_NODES]{};

    // Milestone 51: Authentic NT Free (unscrubbed) & Zeroed (MiZeroPageThread) Page Caches
    uint64_t        m_freeList[PAGE_CACHE_CAP]{};
    uint32_t        m_freeListCount{0};
    uint64_t        m_zeroedList[PAGE_CACHE_CAP]{};
    uint32_t        m_zeroedListCount{0};
    uint64_t        m_zeroThreadRuns{0};
    uint64_t        m_zeroThreadPagesScrubbed{0};
    bool            m_seededFromUefi{false};

    uint64_t lockIrqSave() noexcept {
        uint64_t flags = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
#endif
        while (__atomic_exchange_n(&m_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        return flags;
    }

    void unlockIrqRestore(uint64_t flags) noexcept {
        __atomic_store_n(&m_lock, 0u, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (flags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#else
        (void)flags;
#endif
    }

    static int ctz64(uint64_t val) noexcept {
#if defined(__GNUC__) || defined(__clang__)
        return __builtin_ctzll(val);
#else
        int b = 0;
        while ((val & (1ULL << b)) == 0 && b < 64) ++b;
        return b;
#endif
    }

    static uint32_t probeCpu1GbSupport() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint32_t eax = 0x80000000u, ebx = 0, ecx = 0, edx = 0;
        __asm__ __volatile__("cpuid" : "+a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx));
        if (eax < 0x80000001u) return 0u;
        eax = 0x80000001u;
        __asm__ __volatile__("cpuid" : "+a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx));
        return ((edx >> 26) & 1u);
#else
        return 0u;
#endif
    }

    static void zeroPageFast(uint64_t physAddr) noexcept {
        auto* p = reinterpret_cast<uint64_t*>(physAddr);
        for (size_t k = 0; k < PAGE_SIZE_4KB / sizeof(uint64_t); ++k) p[k] = 0ULL;
    }

    // Must hold m_lock: allocate 1 page strictly from Base Segment 0 (used for segment metadata)
    uint64_t allocBasePageLocked() noexcept {
        for (size_t w = 0; w < PFN_BITMAP_WORDS; ++w) {
            size_t wordIdx = (m_lastSearchWord + w) % PFN_BITMAP_WORDS;
            uint64_t val = m_bitmap[wordIdx];
            if (val != 0xFFFFFFFFFFFFFFFFULL) {
                int b = ctz64(~val);
                m_bitmap[wordIdx] |= (1ULL << b);
                m_allocatedPages++;
                m_lastSearchWord = wordIdx;
                uint64_t pageIdx = (static_cast<uint64_t>(wordIdx) << 6) + static_cast<uint64_t>(b);
                m_pfnLockCount[pageIdx] = 0;
                return PFN_POOL_PHYS_BASE + (pageIdx << PAGE_SHIFT_4KB);
            }
        }
        return 0;
    }

    // Must hold m_lock: allocate 1 page from a specific extended segment
    uint64_t allocExtSegPageLocked(ExtPfnSegment& seg) noexcept {
        if (!seg.inUse || !seg.bitmap) return 0;
        for (size_t w = 0; w < EXT_SEG_BITMAP_WORDS; ++w) {
            size_t wordIdx = (seg.lastSearchWord + w) % EXT_SEG_BITMAP_WORDS;
            uint64_t val = seg.bitmap[wordIdx];
            if (val != 0xFFFFFFFFFFFFFFFFULL) {
                int b = ctz64(~val);
                seg.bitmap[wordIdx] |= (1ULL << b);
                seg.allocatedPages++;
                seg.lastSearchWord = wordIdx;
                uint64_t pageIdx = (static_cast<uint64_t>(wordIdx) << 6) + static_cast<uint64_t>(b);
                seg.lockPages[pageIdx >> 12][pageIdx & 0xFFFu] = 0;
                return seg.physBase + (pageIdx << PAGE_SHIFT_4KB);
            }
        }
        return 0;
    }

    // Must hold m_lock: return cached Free & Zeroed Segment-0 pages back to bitmap so contiguous allocs never fragment
    void drainFreeAndZeroedListsLocked() noexcept {
        while (m_freeListCount > 0) {
            uint64_t pa = m_freeList[--m_freeListCount];
            uint64_t idx = (pa - PFN_POOL_PHYS_BASE) >> PAGE_SHIFT_4KB;
            if (idx < PFN_POOL_PAGES) m_bitmap[idx >> 6] &= ~(1ULL << (idx & 63u));
        }
        while (m_zeroedListCount > 0) {
            uint64_t pa = m_zeroedList[--m_zeroedListCount];
            uint64_t idx = (pa - PFN_POOL_PHYS_BASE) >> PAGE_SHIFT_4KB;
            if (idx < PFN_POOL_PAGES) m_bitmap[idx >> 6] &= ~(1ULL << (idx & 63u));
        }
    }

    // Must hold m_lock: find extended segment owning physAddr
    ExtPfnSegment* findExtSegmentLocked(uint64_t physAddr, uint64_t& outPageIdx) noexcept {
        for (size_t s = 0; s < m_extSegCount; ++s) {
            if (m_extSegs[s].inUse &&
                physAddr >= m_extSegs[s].physBase &&
                physAddr < m_extSegs[s].physBase + EXT_SEG_BYTES) {
                outPageIdx = (physAddr - m_extSegs[s].physBase) >> PAGE_SHIFT_4KB;
                return &m_extSegs[s];
            }
        }
        return nullptr;
    }

    const ExtPfnSegment* findExtSegmentConst(uint64_t physAddr, uint64_t& outPageIdx) const noexcept {
        for (size_t s = 0; s < m_extSegCount; ++s) {
            if (m_extSegs[s].inUse &&
                physAddr >= m_extSegs[s].physBase &&
                physAddr < m_extSegs[s].physBase + EXT_SEG_BYTES) {
                outPageIdx = (physAddr - m_extSegs[s].physBase) >> PAGE_SHIFT_4KB;
                return &m_extSegs[s];
            }
        }
        return nullptr;
    }

public:
    static BareMetalPfnAllocator& get() noexcept {
        static BareMetalPfnAllocator instance;
        return instance;
    }

    void initialize() noexcept {
        uint64_t flags = lockIrqSave();
        for (size_t i = 0; i < PFN_BITMAP_WORDS; ++i) m_bitmap[i] = 0;
        std::memset(m_pfnLockCount, 0, sizeof(m_pfnLockCount));
        m_allocatedPages = 0;
        m_reservedUefiPages = 0;
        m_lockedPages = 0;
        m_largePages2Mb = 0;
        m_lastSearchWord = 0;
        m_baseNumaNode = 0;
        for (size_t s = 0; s < MAX_EXT_SEGMENTS; ++s) m_extSegs[s] = ExtPfnSegment{};
        m_extSegCount = 0;
        for (size_t h = 0; h < MAX_HUGE_1GB; ++h) m_huge1Gb[h] = HugePage1GbSlot{};
        m_huge1GbTotal = 0;
        m_huge1GbActive = 0;
        m_huge1GbAllocCount = 0;
        m_huge1GbFreeCount = 0;
        m_cpuSupports1Gb = probeCpu1GbSupport();
        m_numaNodeCount = 1;
        for (size_t n = 0; n < MAX_NUMA_NODES; ++n) m_numaNodeAllocs[n] = 0;
        m_freeListCount = 0;
        m_zeroedListCount = 0;
        m_zeroThreadRuns = 0;
        m_zeroThreadPagesScrubbed = 0;
        m_seededFromUefi = false;
        unlockIrqRestore(flags);
    }

    [[nodiscard]] bool isSeededFromUefi() const noexcept { return m_seededFromUefi; }

    /**
     * @brief Seed Base PFN Pool (256 MiB) + dynamically discover up to 12 x 128 MiB
     *        Extended PFN Segments + up to 4 x 1 GiB Huge Page Arenas strictly from
     *        UEFI EfiConventionalMemory descriptors (up to 8 GiB identity-mapped RAM).
     */
    template <typename DescT>
    size_t initializeFromDescriptors(const DescT* descs, size_t count, uint32_t freeTypeVal) noexcept {
        if (!descs || count == 0) {
            initialize();
            return PFN_POOL_PAGES;
        }
        uint64_t flags = lockIrqSave();
        for (size_t i = 0; i < PFN_BITMAP_WORDS; ++i) m_bitmap[i] = 0xFFFFFFFFFFFFFFFFULL;
        for (size_t s = 0; s < MAX_EXT_SEGMENTS; ++s) m_extSegs[s] = ExtPfnSegment{};
        m_extSegCount = 0;
        for (size_t h = 0; h < MAX_HUGE_1GB; ++h) m_huge1Gb[h] = HugePage1GbSlot{};
        m_huge1GbTotal = 0;
        m_huge1GbActive = 0;
        m_huge1GbAllocCount = 0;
        m_huge1GbFreeCount = 0;
        m_cpuSupports1Gb = probeCpu1GbSupport();
        m_numaNodeCount = 1;
        m_baseNumaNode = 0;
        for (size_t n = 0; n < MAX_NUMA_NODES; ++n) m_numaNodeAllocs[n] = 0;
        m_freeListCount = 0;
        m_zeroedListCount = 0;
        m_zeroThreadRuns = 0;
        m_zeroThreadPagesScrubbed = 0;

        constexpr uint64_t poolStartPage = PFN_POOL_PHYS_BASE / PAGE_SIZE_4KB;
        constexpr uint64_t poolEndPage   = poolStartPage + PFN_POOL_PAGES;
        size_t freeFound = 0;

        for (size_t d = 0; d < count; ++d) {
            if (static_cast<uint32_t>(descs[d].memoryType) != freeTypeVal) continue;
            uint64_t dStart = descs[d].basePage;
            uint64_t dEnd   = dStart + descs[d].pageCount;
            if (dEnd <= poolStartPage || dStart >= poolEndPage) continue;
            uint64_t s = (dStart > poolStartPage) ? dStart : poolStartPage;
            uint64_t e = (dEnd < poolEndPage) ? dEnd : poolEndPage;
            for (uint64_t p = s; p < e; ++p) {
                uint64_t idx = p - poolStartPage;
                size_t w = static_cast<size_t>(idx / 64);
                int b = static_cast<int>(idx % 64);
                if (m_bitmap[w] & (1ULL << b)) {
                    m_bitmap[w] &= ~(1ULL << b);
                    freeFound++;
                }
            }
        }
        if (freeFound < 1024) {
            for (size_t i = 0; i < PFN_BITMAP_WORDS; ++i) m_bitmap[i] = 0;
            std::memset(m_pfnLockCount, 0, sizeof(m_pfnLockCount));
            m_allocatedPages = 0;
            m_reservedUefiPages = 0;
            m_lockedPages = 0;
            m_largePages2Mb = 0;
            m_lastSearchWord = 0;
            unlockIrqRestore(flags);
            return PFN_POOL_PAGES;
        }
        std::memset(m_pfnLockCount, 0, sizeof(m_pfnLockCount));
        m_reservedUefiPages = PFN_POOL_PAGES - freeFound;
        m_allocatedPages = 0;
        m_lockedPages = 0;
        m_largePages2Mb = 0;
        m_lastSearchWord = 0;

#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        // Coalesce sorted EfiConventionalMemory ranges in [0x20000000, 8 GiB)
        // Reserves [0x18000000, 0x20000000) exclusively for DWM Shadow (8 MiB), AC'97 DMA (4 MiB), & 16x4 MiB Win32k Surfaces!
        struct ByteRange { uint64_t start; uint64_t end; };
        constexpr uint64_t EXT_MIN_PHYS = 0x20000000ULL;                                         // 512 MiB (zero DWM/DMA collision!)
        constexpr uint64_t EXT_MAX_PHYS = 8ULL * PAGE_SIZE_1GB;                                  // 8 GiB boot identity map
        ByteRange ranges[64]{};
        size_t rCount = 0;
        for (size_t d = 0; d < count && rCount < 64; ++d) {
            if (static_cast<uint32_t>(descs[d].memoryType) != freeTypeVal) continue;
            uint64_t rs = descs[d].basePage * PAGE_SIZE_4KB;
            uint64_t re = rs + descs[d].pageCount * PAGE_SIZE_4KB;
            if (re <= EXT_MIN_PHYS || rs >= EXT_MAX_PHYS) continue;
            if (rs < EXT_MIN_PHYS) rs = EXT_MIN_PHYS;
            if (re > EXT_MAX_PHYS) re = EXT_MAX_PHYS;
            if (re > rs) ranges[rCount++] = ByteRange{rs, re};
        }
        // Insertion sort by start address & merge adjacent/overlapping conventional ranges
        for (size_t i = 1; i < rCount; ++i) {
            ByteRange key = ranges[i];
            size_t j = i;
            while (j > 0 && ranges[j - 1].start > key.start) {
                ranges[j] = ranges[j - 1];
                --j;
            }
            ranges[j] = key;
        }
        size_t merged = 0;
        for (size_t i = 0; i < rCount; ++i) {
            if (merged > 0 && ranges[i].start <= ranges[merged - 1].end) {
                if (ranges[i].end > ranges[merged - 1].end) ranges[merged - 1].end = ranges[i].end;
            } else {
                ranges[merged++] = ranges[i];
            }
        }

        // Pass A: Carve clean 1 GiB-aligned hardware Huge Page Arenas (PDPTE.PS=1)
        for (size_t r = 0; r < merged && m_huge1GbTotal < MAX_HUGE_1GB; ++r) {
            uint64_t cand = (ranges[r].start + PAGE_MASK_1GB) & ~PAGE_MASK_1GB;
            if (cand < PAGE_SIZE_1GB) cand = PAGE_SIZE_1GB;
            while (cand + PAGE_SIZE_1GB <= ranges[r].end && m_huge1GbTotal < MAX_HUGE_1GB) {
                m_huge1Gb[m_huge1GbTotal].physBase  = cand;
                m_huge1Gb[m_huge1GbTotal].numaNode  = 0;
                m_huge1Gb[m_huge1GbTotal].inUse     = true;
                m_huge1Gb[m_huge1GbTotal].allocated = false;
                m_huge1GbTotal++;
                cand += PAGE_SIZE_1GB;
            }
        }

        auto overlapsHuge1Gb = [&](uint64_t segStart, uint64_t segEnd) noexcept -> bool {
            for (size_t h = 0; h < m_huge1GbTotal; ++h) {
                uint64_t hs = m_huge1Gb[h].physBase;
                uint64_t he = hs + PAGE_SIZE_1GB;
                if (segStart < he && segEnd > hs) return true;
            }
            return false;
        };

        // Pass B: Dynamically expand PFN DB with 128 MiB Extended Segments (zero static BSS bloat!)
        for (size_t r = 0; r < merged && m_extSegCount < MAX_EXT_SEGMENTS; ++r) {
            uint64_t segBase = (ranges[r].start + (EXT_SEG_BYTES - 1ULL)) & ~(EXT_SEG_BYTES - 1ULL);
            while (segBase + EXT_SEG_BYTES <= ranges[r].end && m_extSegCount < MAX_EXT_SEGMENTS) {
                if (!overlapsHuge1Gb(segBase, segBase + EXT_SEG_BYTES)) {
                    uint64_t bmpPhys = allocBasePageLocked();
                    if (bmpPhys == 0) break;
                    zeroPageFast(bmpPhys);
                    ExtPfnSegment seg{};
                    seg.physBase       = segBase;
                    seg.pageCount      = EXT_SEG_PAGES;
                    seg.bitmap         = reinterpret_cast<uint64_t*>(bmpPhys);
                    seg.allocatedPages = 0;
                    seg.numaNode       = 0;
                    seg.lastSearchWord = 0;
                    bool metaOk = true;
                    for (size_t lp = 0; lp < EXT_SEG_LOCK_PAGES; ++lp) {
                        uint64_t lpPhys = allocBasePageLocked();
                        if (lpPhys == 0) { metaOk = false; break; }
                        zeroPageFast(lpPhys);
                        seg.lockPages[lp] = reinterpret_cast<uint8_t*>(lpPhys);
                    }
                    if (metaOk) {
                        seg.inUse = true;
                        m_extSegs[m_extSegCount++] = seg;
                    }
                }
                segBase += EXT_SEG_BYTES;
            }
        }
#endif
        size_t totalVerified = getTotalPagesUnlocked();
        m_seededFromUefi = true;
        unlockIrqRestore(flags);
        return totalVerified;
    }

    /**
     * @brief Tag Base Segment 0, all Extended PFN Segments, and all 1 GiB Huge Page Arenas
     *        with their exact hardware ACPI SRAT NUMA proximity domain!
     */
    void applySratNumaTopology(uint32_t numaNodeCount, const SratNumaMemRange* ranges, size_t rangeCount) noexcept {
        uint64_t flags = lockIrqSave();
        m_numaNodeCount = (numaNodeCount >= 1u && numaNodeCount <= MAX_NUMA_NODES) ? numaNodeCount : 1u;
        auto lookupNode = [&](uint64_t phys) noexcept -> uint32_t {
            for (size_t i = 0; i < rangeCount; ++i) {
                if (phys >= ranges[i].baseAddr && phys < ranges[i].baseAddr + ranges[i].length) {
                    return (ranges[i].numaNode < MAX_NUMA_NODES) ? ranges[i].numaNode : 0u;
                }
            }
            return 0u;
        };
        m_baseNumaNode = lookupNode(PFN_POOL_PHYS_BASE);
        for (size_t s = 0; s < m_extSegCount; ++s) {
            if (m_extSegs[s].inUse) m_extSegs[s].numaNode = lookupNode(m_extSegs[s].physBase);
        }
        for (size_t h = 0; h < m_huge1GbTotal; ++h) {
            if (m_huge1Gb[h].inUse) m_huge1Gb[h].numaNode = lookupNode(m_huge1Gb[h].physBase);
        }
        unlockIrqRestore(flags);
    }

    /**
     * @brief Allocate a single 4KB physical page preferring a specific ACPI SRAT NUMA node.
     */
    uint64_t allocatePageForNode(uint32_t preferredNode, uint32_t* outActualNode = nullptr) noexcept {
        uint64_t flags = lockIrqSave();
        uint64_t physAddr = 0;
        bool alreadyZeroed = false;
        uint32_t actualNode = m_baseNumaNode;

        if (preferredNode == NUMA_NO_PREF) {
            // Fast-path 1: Pop pre-zeroed frame from MiZeroPageThread Zeroed Page List!
            if (m_zeroedListCount > 0) {
                physAddr = m_zeroedList[--m_zeroedListCount];
                m_allocatedPages++;
                uint64_t pageIdx = (physAddr - PFN_POOL_PHYS_BASE) >> PAGE_SHIFT_4KB;
                if (pageIdx < PFN_POOL_PAGES) m_pfnLockCount[pageIdx] = 0;
                alreadyZeroed = true;
                actualNode = m_baseNumaNode;
            }
            if (!physAddr) {
                physAddr = allocBasePageLocked();
                actualNode = m_baseNumaNode;
            }
            if (!physAddr) {
                for (size_t s = 0; s < m_extSegCount && !physAddr; ++s) {
                    physAddr = allocExtSegPageLocked(m_extSegs[s]);
                    if (physAddr) actualNode = m_extSegs[s].numaNode;
                }
            }
        } else {
            uint32_t target = (preferredNode < m_numaNodeCount) ? preferredNode : 0u;
            // First try Extended Segments matching target SRAT NUMA node (and Base Segment 0 if it matches!)
            if (m_baseNumaNode == target) {
                if (m_zeroedListCount > 0) {
                    physAddr = m_zeroedList[--m_zeroedListCount];
                    m_allocatedPages++;
                    uint64_t pageIdx = (physAddr - PFN_POOL_PHYS_BASE) >> PAGE_SHIFT_4KB;
                    if (pageIdx < PFN_POOL_PAGES) m_pfnLockCount[pageIdx] = 0;
                    alreadyZeroed = true;
                    actualNode = target;
                }
                if (!physAddr) {
                    physAddr = allocBasePageLocked();
                    if (physAddr) actualNode = target;
                }
            }
            if (!physAddr) {
                for (size_t s = 0; s < m_extSegCount && !physAddr; ++s) {
                    if (m_extSegs[s].inUse && m_extSegs[s].numaNode == target) {
                        physAddr = allocExtSegPageLocked(m_extSegs[s]);
                        if (physAddr) actualNode = m_extSegs[s].numaNode;
                    }
                }
            }
            // Fallback to any available node if preferred node is exhausted
            if (!physAddr) {
                physAddr = allocBasePageLocked();
                actualNode = m_baseNumaNode;
                for (size_t s = 0; s < m_extSegCount && !physAddr; ++s) {
                    physAddr = allocExtSegPageLocked(m_extSegs[s]);
                    if (physAddr) actualNode = m_extSegs[s].numaNode;
                }
            }
            if (physAddr && actualNode < MAX_NUMA_NODES) {
                m_numaNodeAllocs[actualNode]++;
            }
        }

        unlockIrqRestore(flags);
        if (outActualNode) *outActualNode = actualNode;
        if (physAddr != 0 && !alreadyZeroed) {
            zeroPageFast(physAddr);
        }
        return physAddr;
    }

    /**
     * @brief Allocate a single 4KB physical page using HMB 2.0 O(1) 64-bit bit-vector tzcnt scan (SMP IRQ-safe).
     */
    uint64_t allocatePage() noexcept {
        return allocatePageForNode(NUMA_NO_PREF, nullptr);
    }

    /**
     * @brief Free an allocated 4KB physical page (routes seamlessly across Base Segment 0 & Extended Segments).
     */
    void freePage(uint64_t physAddr) noexcept {
        if (physAddr < PFN_POOL_PHYS_BASE) return;
        uint64_t flags = lockIrqSave();

        if (physAddr < PFN_POOL_PHYS_BASE + (PFN_POOL_PAGES * PAGE_SIZE_4KB)) {
            uint64_t pageIdx = (physAddr - PFN_POOL_PHYS_BASE) >> PAGE_SHIFT_4KB;
            size_t wordIdx = static_cast<size_t>(pageIdx >> 6);
            int bitIdx = static_cast<int>(pageIdx & 63u);
            if (m_pfnLockCount[pageIdx] > 0) {
                m_pfnLockCount[pageIdx] = 0;
                if (m_lockedPages > 0) m_lockedPages--;
            }
            if (m_bitmap[wordIdx] & (1ULL << bitIdx)) {
                if (m_allocatedPages > 0) m_allocatedPages--;
                if (m_freeListCount < PAGE_CACHE_CAP) {
                    // Place on NT Free Page List (bitmap bit remains 1 until MiZeroPageThread scrubs or drained)
                    m_freeList[m_freeListCount++] = physAddr & ~PAGE_MASK_4KB;
                } else {
                    m_bitmap[wordIdx] &= ~(1ULL << bitIdx);
                }
            }
            unlockIrqRestore(flags);
            return;
        }

        uint64_t segPageIdx = 0;
        if (auto* seg = findExtSegmentLocked(physAddr, segPageIdx)) {
            uint8_t& lc = seg->lockPages[segPageIdx >> 12][segPageIdx & 0xFFFu];
            if (lc > 0) {
                lc = 0;
                if (m_lockedPages > 0) m_lockedPages--;
            }
            size_t w = static_cast<size_t>(segPageIdx >> 6);
            int b = static_cast<int>(segPageIdx & 63u);
            if (seg->bitmap[w] & (1ULL << b)) {
                seg->bitmap[w] &= ~(1ULL << b);
                if (seg->allocatedPages > 0) seg->allocatedPages--;
            }
        }
        unlockIrqRestore(flags);
    }

    /**
     * @brief Authentic NT MiZeroPageThread pass: scrubs unscrubbed Free List frames -> Zeroed List!
     */
    uint32_t runZeroPageThread(uint32_t maxPages = 32u) noexcept {
        uint64_t batch[PAGE_CACHE_CAP]{};
        uint32_t popped = 0u;
        {
            uint64_t flags = lockIrqSave();
            m_zeroThreadRuns++;
            uint32_t limit = (maxPages == 0u || maxPages > PAGE_CACHE_CAP) ? static_cast<uint32_t>(PAGE_CACHE_CAP) : maxPages;
            while (popped < limit && m_freeListCount > 0) {
                batch[popped++] = m_freeList[--m_freeListCount];
            }
            unlockIrqRestore(flags);
        }
        for (uint32_t i = 0; i < popped; ++i) {
            zeroPageFast(batch[i]);
        }
        if (popped > 0u) {
            uint64_t flags = lockIrqSave();
            for (uint32_t i = 0; i < popped; ++i) {
                if (m_zeroedListCount < PAGE_CACHE_CAP) {
                    m_zeroedList[m_zeroedListCount++] = batch[i];
                } else {
                    uint64_t idx = (batch[i] - PFN_POOL_PHYS_BASE) >> PAGE_SHIFT_4KB;
                    if (idx < PFN_POOL_PAGES) m_bitmap[idx >> 6] &= ~(1ULL << (idx & 63u));
                }
            }
            m_zeroThreadPagesScrubbed += popped;
            unlockIrqRestore(flags);
        }
        return popped;
    }

    /**
     * @brief Pin a physical 4 KiB PFN frame (VirtualLock / MmProbeAndLockPages).
     */
    bool lockPage(uint64_t physAddr) noexcept {
        if (physAddr < PFN_POOL_PHYS_BASE) return false;
        uint64_t flags = lockIrqSave();
        if (physAddr < PFN_POOL_PHYS_BASE + (PFN_POOL_PAGES * PAGE_SIZE_4KB)) {
            uint64_t pageIdx = (physAddr - PFN_POOL_PHYS_BASE) >> PAGE_SHIFT_4KB;
            if (m_pfnLockCount[pageIdx] < 255u) {
                if (m_pfnLockCount[pageIdx] == 0u) m_lockedPages++;
                m_pfnLockCount[pageIdx]++;
            }
            unlockIrqRestore(flags);
            return true;
        }
        uint64_t segPageIdx = 0;
        if (auto* seg = findExtSegmentLocked(physAddr, segPageIdx)) {
            uint8_t& lc = seg->lockPages[segPageIdx >> 12][segPageIdx & 0xFFFu];
            if (lc < 255u) {
                if (lc == 0u) m_lockedPages++;
                lc++;
            }
            unlockIrqRestore(flags);
            return true;
        }
        unlockIrqRestore(flags);
        return false;
    }

    /**
     * @brief Unpin a physical 4 KiB PFN frame (VirtualUnlock / MmUnlockPages).
     */
    bool unlockPage(uint64_t physAddr) noexcept {
        if (physAddr < PFN_POOL_PHYS_BASE) return false;
        uint64_t flags = lockIrqSave();
        if (physAddr < PFN_POOL_PHYS_BASE + (PFN_POOL_PAGES * PAGE_SIZE_4KB)) {
            uint64_t pageIdx = (physAddr - PFN_POOL_PHYS_BASE) >> PAGE_SHIFT_4KB;
            if (m_pfnLockCount[pageIdx] > 0u) {
                m_pfnLockCount[pageIdx]--;
                if (m_pfnLockCount[pageIdx] == 0u && m_lockedPages > 0) m_lockedPages--;
            }
            unlockIrqRestore(flags);
            return true;
        }
        uint64_t segPageIdx = 0;
        if (auto* seg = findExtSegmentLocked(physAddr, segPageIdx)) {
            uint8_t& lc = seg->lockPages[segPageIdx >> 12][segPageIdx & 0xFFFu];
            if (lc > 0u) {
                lc--;
                if (lc == 0u && m_lockedPages > 0) m_lockedPages--;
            }
            unlockIrqRestore(flags);
            return true;
        }
        unlockIrqRestore(flags);
        return false;
    }

    [[nodiscard]] bool isPageLocked(uint64_t physAddr) const noexcept {
        if (physAddr < PFN_POOL_PHYS_BASE) return false;
        if (physAddr < PFN_POOL_PHYS_BASE + (PFN_POOL_PAGES * PAGE_SIZE_4KB)) {
            uint64_t pageIdx = (physAddr - PFN_POOL_PHYS_BASE) >> PAGE_SHIFT_4KB;
            return m_pfnLockCount[pageIdx] > 0u;
        }
        uint64_t segPageIdx = 0;
        if (const auto* seg = findExtSegmentConst(physAddr, segPageIdx)) {
            return seg->lockPages[segPageIdx >> 12][segPageIdx & 0xFFFu] > 0u;
        }
        return false;
    }

    /**
     * @brief HMB 2.0 O(1) 2 MiB-Aligned Large Page Allocator (8 consecutive 64-bit bitmap words = 512 frames).
     */
    uint64_t allocateLargePage2Mb() noexcept {
        static_assert((PFN_POOL_PHYS_BASE & PAGE_MASK_2MB) == 0ULL, "PFN_POOL_PHYS_BASE must be 2 MiB aligned");
        uint64_t flags = lockIrqSave();
        drainFreeAndZeroedListsLocked();
        uint64_t physAddr = 0;
        for (size_t w = 0; w + 8 <= PFN_BITMAP_WORDS; w += 8) {
            uint64_t combined = m_bitmap[w]     | m_bitmap[w + 1] | m_bitmap[w + 2] | m_bitmap[w + 3] |
                                m_bitmap[w + 4] | m_bitmap[w + 5] | m_bitmap[w + 6] | m_bitmap[w + 7];
            if (combined == 0ULL) {
                for (size_t k = 0; k < 8; ++k) m_bitmap[w + k] = 0xFFFFFFFFFFFFFFFFULL;
                m_allocatedPages += PAGES_PER_2MB;
                m_largePages2Mb++;
                uint64_t baseIdx = static_cast<uint64_t>(w) << 6;
                std::memset(m_pfnLockCount + baseIdx, 0, PAGES_PER_2MB);
                physAddr = PFN_POOL_PHYS_BASE + (baseIdx << PAGE_SHIFT_4KB);
                break;
            }
        }
        unlockIrqRestore(flags);
        if (physAddr != 0) {
            auto* p = reinterpret_cast<uint64_t*>(physAddr);
            for (size_t k = 0; k < PAGE_SIZE_2MB / sizeof(uint64_t); ++k) {
                p[k] = 0ULL;
            }
        }
        return physAddr;
    }

    /**
     * @brief Reclaim a 2 MiB-aligned hardware Large Page (512 contiguous 4 KiB frames).
     */
    void freeLargePage2Mb(uint64_t physAddr) noexcept {
        if (physAddr < PFN_POOL_PHYS_BASE || (physAddr & PAGE_MASK_2MB) != 0ULL) return;
        uint64_t pageIdx = (physAddr - PFN_POOL_PHYS_BASE) >> PAGE_SHIFT_4KB;
        if (pageIdx + PAGES_PER_2MB > PFN_POOL_PAGES) return;
        size_t w = static_cast<size_t>(pageIdx >> 6);
        uint64_t flags = lockIrqSave();
        bool wasAllocated = (m_bitmap[w] == 0xFFFFFFFFFFFFFFFFULL);
        for (size_t k = 0; k < 8; ++k) m_bitmap[w + k] = 0ULL;
        for (size_t i = 0; i < PAGES_PER_2MB; ++i) {
            if (m_pfnLockCount[pageIdx + i] > 0u) {
                m_pfnLockCount[pageIdx + i] = 0u;
                if (m_lockedPages > 0) m_lockedPages--;
            }
        }
        if (wasAllocated) {
            if (m_allocatedPages >= PAGES_PER_2MB) m_allocatedPages -= PAGES_PER_2MB;
            if (m_largePages2Mb > 0) m_largePages2Mb--;
        }
        unlockIrqRestore(flags);
    }

    /**
     * @brief Allocate a genuine 1 GiB-aligned contiguous physical RAM arena for PDPTE.PS=1 Huge Pages!
     */
    uint64_t allocateHugePage1Gb(uint32_t preferredNode, uint32_t* outNodeId = nullptr) noexcept {
        if (m_cpuSupports1Gb == 0u) return 0;
        uint64_t flags = lockIrqSave();
        uint64_t phys1Gb = 0;
        uint32_t actualNode = 0;
        // First pass: prefer matching SRAT NUMA node
        for (size_t h = 0; h < m_huge1GbTotal; ++h) {
            if (m_huge1Gb[h].inUse && !m_huge1Gb[h].allocated &&
                (preferredNode == NUMA_NO_PREF || m_huge1Gb[h].numaNode == preferredNode)) {
                m_huge1Gb[h].allocated = true;
                m_huge1GbActive++;
                m_huge1GbAllocCount++;
                phys1Gb = m_huge1Gb[h].physBase;
                actualNode = m_huge1Gb[h].numaNode;
                break;
            }
        }
        // Fallback pass: any free 1 GiB arena
        if (!phys1Gb) {
            for (size_t h = 0; h < m_huge1GbTotal; ++h) {
                if (m_huge1Gb[h].inUse && !m_huge1Gb[h].allocated) {
                    m_huge1Gb[h].allocated = true;
                    m_huge1GbActive++;
                    m_huge1GbAllocCount++;
                    phys1Gb = m_huge1Gb[h].physBase;
                    actualNode = m_huge1Gb[h].numaNode;
                    break;
                }
            }
        }
        unlockIrqRestore(flags);
        if (outNodeId) *outNodeId = actualNode;
        if (phys1Gb != 0) {
            // Zero head (64 KiB), 256/512/768 MiB checkpoints (64 KiB each), and tail (64 KiB) via GPRs (0 XMM clobber!)
            const uint64_t offsets[5] = {
                0ULL,
                256ULL * 1024ULL * 1024ULL,
                512ULL * 1024ULL * 1024ULL,
                768ULL * 1024ULL * 1024ULL,
                PAGE_SIZE_1GB - 65536ULL
            };
            for (size_t c = 0; c < 5; ++c) {
                auto* p = reinterpret_cast<uint64_t*>(phys1Gb + offsets[c]);
                for (size_t k = 0; k < 65536ULL / sizeof(uint64_t); ++k) p[k] = 0ULL;
            }
        }
        return phys1Gb;
    }

    /**
     * @brief Reclaim a 1 GiB hardware Huge Page arena cleanly.
     */
    void freeHugePage1Gb(uint64_t phys1Gb) noexcept {
        if ((phys1Gb & PAGE_MASK_1GB) != 0ULL) return;
        uint64_t flags = lockIrqSave();
        for (size_t h = 0; h < m_huge1GbTotal; ++h) {
            if (m_huge1Gb[h].inUse && m_huge1Gb[h].allocated && m_huge1Gb[h].physBase == phys1Gb) {
                m_huge1Gb[h].allocated = false;
                if (m_huge1GbActive > 0) m_huge1GbActive--;
                m_huge1GbFreeCount++;
                break;
            }
        }
        unlockIrqRestore(flags);
    }

    /**
     * @brief Allocate `pageCount` physically contiguous 4 KiB pages (< 4 GiB) for HAL DMA Common Buffers / Big-Pool.
     */
    uint64_t allocateContiguousPages(size_t pageCount) noexcept {
        if (pageCount == 0 || pageCount > 4096) return 0;
        uint64_t flags = lockIrqSave();
        drainFreeAndZeroedListsLocked();
        size_t runStart = 0;
        size_t runLen = 0;
        bool found = false;
        for (size_t idx = 0; idx < PFN_POOL_PAGES; ++idx) {
            size_t w = idx / 64;
            int b = static_cast<int>(idx % 64);
            if ((m_bitmap[w] & (1ULL << b)) == 0ULL) {
                if (runLen == 0) runStart = idx;
                runLen++;
                if (runLen == pageCount) {
                    found = true;
                    break;
                }
            } else {
                runLen = 0;
            }
        }
        uint64_t physAddr = 0;
        if (found) {
            for (size_t k = 0; k < pageCount; ++k) {
                size_t idx = runStart + k;
                m_bitmap[idx / 64] |= (1ULL << (idx % 64));
            }
            m_allocatedPages += pageCount;
            physAddr = PFN_POOL_PHYS_BASE + (static_cast<uint64_t>(runStart) * PAGE_SIZE_4KB);
        }
        unlockIrqRestore(flags);
        if (physAddr != 0) {
            auto* p = reinterpret_cast<uint64_t*>(physAddr);
            for (size_t k = 0; k < (pageCount * PAGE_SIZE_4KB) / sizeof(uint64_t); ++k) {
                p[k] = 0;
            }
        }
        return physAddr;
    }

    /**
     * @brief Free `pageCount` physically contiguous 4 KiB pages back to the PFN pool.
     */
    void freeContiguousPages(uint64_t physAddr, size_t pageCount) noexcept {
        for (size_t k = 0; k < pageCount; ++k) {
            freePage(physAddr + static_cast<uint64_t>(k) * PAGE_SIZE_4KB);
        }
    }

    [[nodiscard]] size_t getTotalPagesUnlocked() const noexcept {
        size_t tot = PFN_POOL_PAGES - m_reservedUefiPages;
        for (size_t s = 0; s < m_extSegCount; ++s) {
            if (m_extSegs[s].inUse) tot += m_extSegs[s].pageCount;
        }
        return tot;
    }

    [[nodiscard]] size_t getAllocatedPages() const noexcept {
        size_t alloc = m_allocatedPages;
        for (size_t s = 0; s < m_extSegCount; ++s) {
            if (m_extSegs[s].inUse) alloc += m_extSegs[s].allocatedPages;
        }
        return alloc;
    }
    [[nodiscard]] size_t getReservedUefiPages() const noexcept { return m_reservedUefiPages; }
    [[nodiscard]] size_t getLockedPages() const noexcept { return m_lockedPages; }
    [[nodiscard]] size_t getLargePages2Mb() const noexcept { return m_largePages2Mb; }
    [[nodiscard]] size_t getTotalPages() const noexcept { return getTotalPagesUnlocked(); }
    [[nodiscard]] size_t getFreePages() const noexcept {
        size_t avail = getTotalPagesUnlocked();
        size_t alloc = getAllocatedPages();
        return (avail > alloc) ? (avail - alloc) : 0;
    }
    [[nodiscard]] size_t getPoolSizeBytes() const noexcept { return getTotalPages() * PAGE_SIZE_4KB; }

    // Milestone 51 Telemetry Getters
    [[nodiscard]] uint32_t getSegmentCount() const noexcept { return static_cast<uint32_t>(1u + m_extSegCount); }
    [[nodiscard]] uint32_t getNumaNodeCount() const noexcept { return m_numaNodeCount; }
    [[nodiscard]] uint32_t getCpuSupports1Gb() const noexcept { return m_cpuSupports1Gb; }
    [[nodiscard]] uint32_t getHuge1GbTotal() const noexcept { return static_cast<uint32_t>(m_huge1GbTotal); }
    [[nodiscard]] uint32_t getHuge1GbActive() const noexcept { return static_cast<uint32_t>(m_huge1GbActive); }
    [[nodiscard]] uint64_t getHuge1GbAllocCount() const noexcept { return m_huge1GbAllocCount; }
    [[nodiscard]] uint64_t getHuge1GbFreeCount() const noexcept { return m_huge1GbFreeCount; }
    [[nodiscard]] uint32_t getFreeListCount() const noexcept { return m_freeListCount; }
    [[nodiscard]] uint32_t getZeroedListCount() const noexcept { return m_zeroedListCount; }
    [[nodiscard]] uint64_t getZeroThreadRuns() const noexcept { return m_zeroThreadRuns; }
    [[nodiscard]] uint64_t getZeroThreadPagesScrubbed() const noexcept { return m_zeroThreadPagesScrubbed; }

    void getNumaStats(uint64_t outTotal[4], uint64_t outFree[4], uint64_t outAllocs[4]) const noexcept {
        for (size_t n = 0; n < MAX_NUMA_NODES; ++n) {
            outTotal[n]  = 0;
            outFree[n]   = 0;
            outAllocs[n] = m_numaNodeAllocs[n];
        }
        uint32_t bn = (m_baseNumaNode < MAX_NUMA_NODES) ? m_baseNumaNode : 0u;
        size_t baseAvail = PFN_POOL_PAGES - m_reservedUefiPages;
        outTotal[bn] += baseAvail;
        outFree[bn]  += (baseAvail > m_allocatedPages) ? (baseAvail - m_allocatedPages) : 0;
        for (size_t s = 0; s < m_extSegCount; ++s) {
            if (!m_extSegs[s].inUse) continue;
            uint32_t sn = (m_extSegs[s].numaNode < MAX_NUMA_NODES) ? m_extSegs[s].numaNode : 0u;
            outTotal[sn] += m_extSegs[s].pageCount;
            outFree[sn]  += (m_extSegs[s].pageCount > m_extSegs[s].allocatedPages)
                          ? (m_extSegs[s].pageCount - m_extSegs[s].allocatedPages) : 0;
        }
    }
};

// ============================================================================
// 1B. Authentic Windows NT Modified & Standby Page State Lists (Milestone 51)
//     Leaf-locked store shared cleanly by BareMetalPaging teardown & VMM.
// ============================================================================

struct NtPageListEntry {
    uint64_t cr3Phys{0};
    uint64_t va{0};
    uint64_t phys{0};
    uint64_t savedFlags{0};
    uint32_t hmbSlot{0};
    bool     inUse{false};
};

class BareMetalPageListStore {
public:
    static constexpr size_t MAX_LIST_ENTRIES = 128;

private:
    NtPageListEntry   m_modified[MAX_LIST_ENTRIES]{};
    uint32_t          m_modifiedCount{0};
    NtPageListEntry   m_standby[MAX_LIST_ENTRIES]{};
    uint32_t          m_standbyCount{0};
    uint64_t          m_softFaultsFromModified{0};
    uint64_t          m_softFaultsFromStandby{0};
    uint64_t          m_modifiedWriterRuns{0};
    uint64_t          m_modifiedPagesFlushed{0};
    mutable volatile uint32_t m_lock{0};

    uint64_t lockIrqSave() const noexcept {
        uint64_t flags = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
#endif
        while (__atomic_exchange_n(&m_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        return flags;
    }

    void unlockIrqRestore(uint64_t flags) const noexcept {
        __atomic_store_n(&m_lock, 0u, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (flags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#else
        (void)flags;
#endif
    }

public:
    static BareMetalPageListStore& get() noexcept {
        static BareMetalPageListStore instance;
        return instance;
    }

    void reset() noexcept {
        uint64_t flags = lockIrqSave();
        for (size_t i = 0; i < MAX_LIST_ENTRIES; ++i) {
            m_modified[i] = NtPageListEntry{};
            m_standby[i]  = NtPageListEntry{};
        }
        m_modifiedCount = 0;
        m_standbyCount  = 0;
        m_softFaultsFromModified = 0;
        m_softFaultsFromStandby  = 0;
        m_modifiedWriterRuns     = 0;
        m_modifiedPagesFlushed   = 0;
        unlockIrqRestore(flags);
    }

    bool enqueueModified(uint64_t cr3Phys, uint64_t va, uint64_t phys, uint64_t savedFlags) noexcept {
        uint64_t flags = lockIrqSave();
        for (size_t i = 0; i < MAX_LIST_ENTRIES; ++i) {
            if (!m_modified[i].inUse) {
                m_modified[i] = NtPageListEntry{ cr3Phys, va, phys, savedFlags, 0u, true };
                m_modifiedCount++;
                unlockIrqRestore(flags);
                return true;
            }
        }
        unlockIrqRestore(flags);
        return false;
    }

    bool reclaimModified(uint64_t cr3Phys, uint64_t va, NtPageListEntry& outEntry, bool isSoftFault) noexcept {
        uint64_t flags = lockIrqSave();
        for (size_t i = 0; i < MAX_LIST_ENTRIES; ++i) {
            if (m_modified[i].inUse && m_modified[i].cr3Phys == cr3Phys && m_modified[i].va == va) {
                outEntry = m_modified[i];
                m_modified[i].inUse = false;
                if (m_modifiedCount > 0) m_modifiedCount--;
                if (isSoftFault) m_softFaultsFromModified++;
                unlockIrqRestore(flags);
                return true;
            }
        }
        unlockIrqRestore(flags);
        return false;
    }

    bool popModifiedForWriter(NtPageListEntry& outEntry) noexcept {
        uint64_t flags = lockIrqSave();
        for (size_t i = 0; i < MAX_LIST_ENTRIES; ++i) {
            if (m_modified[i].inUse) {
                outEntry = m_modified[i];
                m_modified[i].inUse = false;
                if (m_modifiedCount > 0) m_modifiedCount--;
                unlockIrqRestore(flags);
                return true;
            }
        }
        unlockIrqRestore(flags);
        return false;
    }

    bool pushStandby(const NtPageListEntry& entry, NtPageListEntry& outEvicted, bool& outHadEvicted) noexcept {
        outHadEvicted = false;
        uint64_t flags = lockIrqSave();
        for (size_t i = 0; i < MAX_LIST_ENTRIES; ++i) {
            if (!m_standby[i].inUse) {
                m_standby[i] = entry;
                m_standby[i].inUse = true;
                m_standbyCount++;
                unlockIrqRestore(flags);
                return true;
            }
        }
        // Evict slot 0 (FIFO oldest Standby frame) so caller can switch its PTE to pure HMB Transition & free PFN
        outEvicted = m_standby[0];
        outHadEvicted = true;
        m_standby[0] = entry;
        m_standby[0].inUse = true;
        unlockIrqRestore(flags);
        return true;
    }

    bool reclaimStandby(uint64_t cr3Phys, uint64_t va, NtPageListEntry& outEntry, bool isSoftFault) noexcept {
        uint64_t flags = lockIrqSave();
        for (size_t i = 0; i < MAX_LIST_ENTRIES; ++i) {
            if (m_standby[i].inUse && m_standby[i].cr3Phys == cr3Phys && m_standby[i].va == va) {
                outEntry = m_standby[i];
                m_standby[i].inUse = false;
                if (m_standbyCount > 0) m_standbyCount--;
                if (isSoftFault) m_softFaultsFromStandby++;
                unlockIrqRestore(flags);
                return true;
            }
        }
        unlockIrqRestore(flags);
        return false;
    }

    void recordWriterRun(uint32_t flushedCount) noexcept {
        uint64_t flags = lockIrqSave();
        m_modifiedWriterRuns++;
        m_modifiedPagesFlushed += flushedCount;
        unlockIrqRestore(flags);
    }

    [[nodiscard]] uint32_t getModifiedCount() const noexcept { return m_modifiedCount; }
    [[nodiscard]] uint32_t getStandbyCount() const noexcept { return m_standbyCount; }
    [[nodiscard]] uint64_t getSoftFaultsFromModified() const noexcept { return m_softFaultsFromModified; }
    [[nodiscard]] uint64_t getSoftFaultsFromStandby() const noexcept { return m_softFaultsFromStandby; }
    [[nodiscard]] uint64_t getModifiedWriterRuns() const noexcept { return m_modifiedWriterRuns; }
    [[nodiscard]] uint64_t getModifiedPagesFlushed() const noexcept { return m_modifiedPagesFlushed; }
};

// ============================================================================
// 2. x86-64 4-Level Page Table Walking & Page Insertion
// ============================================================================

class BareMetalPaging {
public:
    /**
     * @brief Map a virtual page to a physical page in the active or specified PML4.
     * Automatically allocates intermediate PDPT, PD, and PT tables if not present.
     */
    static bool mapVirtualPage(uint64_t cr3Phys, uint64_t va, uint64_t physAddr, uint64_t flags) noexcept {
        if (cr3Phys == 0) return false;
        va &= ~PAGE_MASK_4KB;
        physAddr &= ~PAGE_MASK_4KB;

        // Temporarily clear CR0.WP (bit 16) so Ring 0 can update UEFI OVMF read-only page-table pages
        uint64_t savedCr0 = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %%cr0, %0" : "=r"(savedCr0));
        if (savedCr0 & (1ULL << 16)) {
            uint64_t wpOff = savedCr0 & ~(1ULL << 16);
            __asm__ __volatile__("mov %0, %%cr0" : : "r"(wpOff) : "memory");
        }
#endif
        struct Cr0WpRestore {
            uint64_t orig;
            ~Cr0WpRestore() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
                if (orig & (1ULL << 16)) {
                    __asm__ __volatile__("mov %0, %%cr0" : : "r"(orig) : "memory");
                }
#else
                (void)orig;
#endif
            }
        } wpRestore{savedCr0};

        uint64_t pml4Idx = (va >> 39) & 0x1FF;
        uint64_t pdptIdx = (va >> 30) & 0x1FF;
        uint64_t pdIdx   = (va >> 21) & 0x1FF;
        uint64_t ptIdx   = (va >> 12) & 0x1FF;

        auto* pml4 = reinterpret_cast<uint64_t*>(cr3Phys);

        // Level 4 -> Level 3 (PDPT)
        if (!(pml4[pml4Idx] & PTE_PRESENT)) {
            uint64_t newPdpt = BareMetalPfnAllocator::get().allocatePage();
            if (!newPdpt) return false;
            pml4[pml4Idx] = newPdpt | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        } else {
            pml4[pml4Idx] |= (PTE_WRITABLE | PTE_USER); // Ensure user-accessible
        }

        uint64_t pdptPhys = pml4[pml4Idx] & PTE_PHYS_MASK;
        auto* pdpt = reinterpret_cast<uint64_t*>(pdptPhys);

        // Level 3 -> Level 2 (PD)
        if (!(pdpt[pdptIdx] & PTE_PRESENT)) {
            uint64_t newPd = BareMetalPfnAllocator::get().allocatePage();
            if (!newPd) return false;
            pdpt[pdptIdx] = newPd | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        } else if (pdpt[pdptIdx] & PTE_LARGE_PAGE) {
            // Split 1GB large page into 512 x 2MB pages
            uint64_t newPdPhys = BareMetalPfnAllocator::get().allocatePage();
            if (!newPdPhys) return false;
            auto* newPd = reinterpret_cast<uint64_t*>(newPdPhys);
            uint64_t base1Gb = pdpt[pdptIdx] & 0x000FFFFFC0000000ULL;
            uint64_t lowFlags = pdpt[pdptIdx] & 0xFFFULL;
            uint64_t nxFlag = pdpt[pdptIdx] & PTE_NO_EXECUTE;
            for (uint64_t i = 0; i < 512; ++i) {
                newPd[i] = (base1Gb + (i * 0x200000ULL)) | lowFlags | nxFlag | PTE_LARGE_PAGE;
            }
            pdpt[pdptIdx] = newPdPhys | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        } else {
            pdpt[pdptIdx] |= (PTE_WRITABLE | PTE_USER);
        }

        uint64_t pdPhys = pdpt[pdptIdx] & PTE_PHYS_MASK;
        auto* pd = reinterpret_cast<uint64_t*>(pdPhys);

        // Level 2 -> Level 1 (PT)
        if (!(pd[pdIdx] & PTE_PRESENT)) {
            uint64_t newPt = BareMetalPfnAllocator::get().allocatePage();
            if (!newPt) return false;
            pd[pdIdx] = newPt | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        } else if (pd[pdIdx] & PTE_LARGE_PAGE) {
            // Split 2MB large page into 512 x 4KB pages
            uint64_t newPtPhys = BareMetalPfnAllocator::get().allocatePage();
            if (!newPtPhys) return false;
            auto* newPt = reinterpret_cast<uint64_t*>(newPtPhys);
            uint64_t base2Mb = pd[pdIdx] & 0x000FFFFFFFE00000ULL;
            uint64_t lowFlags = (pd[pdIdx] & 0xFFFULL) & ~PTE_LARGE_PAGE;
            uint64_t nxFlag = pd[pdIdx] & PTE_NO_EXECUTE;
            for (uint64_t i = 0; i < 512; ++i) {
                newPt[i] = (base2Mb + (i * PAGE_SIZE_4KB)) | lowFlags | nxFlag;
            }
            pd[pdIdx] = newPtPhys | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        } else {
            pd[pdIdx] |= (PTE_WRITABLE | PTE_USER);
        }

        uint64_t ptPhys = pd[pdIdx] & PTE_PHYS_MASK;
        auto* pt = reinterpret_cast<uint64_t*>(ptPhys);

        // Map target leaf PTE
        pt[ptIdx] = physAddr | flags | PTE_PRESENT;

        // Invalidate TLB for this virtual address and reload CR3 to flush paging-structure caches
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("invlpg (%0)" : : "r"(va) : "memory");
        uint64_t currentCr3 = 0;
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(currentCr3));
        if ((currentCr3 & PTE_PHYS_MASK) == cr3Phys) {
            __asm__ __volatile__("mov %0, %%cr3" : : "r"(currentCr3) : "memory");
        }
#endif
        return true;
    }

    /**
     * @brief Unmap a virtual page and invalidate TLB.
     */
    static bool unmapVirtualPage(uint64_t cr3Phys, uint64_t va, bool freePhysical = true) noexcept {
        if (cr3Phys == 0) return false;
        va &= ~PAGE_MASK_4KB;

        uint64_t savedCr0 = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %%cr0, %0" : "=r"(savedCr0));
        if (savedCr0 & (1ULL << 16)) {
            uint64_t wpOff = savedCr0 & ~(1ULL << 16);
            __asm__ __volatile__("mov %0, %%cr0" : : "r"(wpOff) : "memory");
        }
#endif
        struct Cr0WpRestore {
            uint64_t orig;
            ~Cr0WpRestore() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
                if (orig & (1ULL << 16)) {
                    __asm__ __volatile__("mov %0, %%cr0" : : "r"(orig) : "memory");
                }
#else
                (void)orig;
#endif
            }
        } wpRestore{savedCr0};

        uint64_t pml4Idx = (va >> 39) & 0x1FF;
        uint64_t pdptIdx = (va >> 30) & 0x1FF;
        uint64_t pdIdx   = (va >> 21) & 0x1FF;
        uint64_t ptIdx   = (va >> 12) & 0x1FF;

        auto* pml4 = reinterpret_cast<uint64_t*>(cr3Phys);
        if (!(pml4[pml4Idx] & PTE_PRESENT)) return false;

        auto* pdpt = reinterpret_cast<uint64_t*>(pml4[pml4Idx] & PTE_PHYS_MASK);
        if (!(pdpt[pdptIdx] & PTE_PRESENT) || (pdpt[pdptIdx] & PTE_LARGE_PAGE)) return false;

        auto* pd = reinterpret_cast<uint64_t*>(pdpt[pdptIdx] & PTE_PHYS_MASK);
        if (!(pd[pdIdx] & PTE_PRESENT) || (pd[pdIdx] & PTE_LARGE_PAGE)) return false;

        auto* pt = reinterpret_cast<uint64_t*>(pd[pdIdx] & PTE_PHYS_MASK);
        uint64_t entry = pt[ptIdx];
        if (entry == 0) return false;

        uint64_t physAddr = entry & PTE_PHYS_MASK;
        bool isTransition = ((entry & PTE_PRESENT) == 0 && (entry & PTE_TRANSITION) != 0);
        bool hasBackingPfn = ((entry & PTE_PRESENT) != 0 || ((entry & PTE_GUARD) != 0 && (entry & PTE_DEMAND_ZERO) == 0));
        pt[ptIdx] = 0;

        if (isTransition) {
            if (entry & PTE_MODIFIED_LIST) {
                NtPageListEntry mle{};
                BareMetalPageListStore::get().reclaimModified(cr3Phys & PTE_PHYS_MASK, va, mle, false);
                if (freePhysical && physAddr >= PFN_POOL_PHYS_BASE) {
                    BareMetalPfnAllocator::get().freePage(physAddr);
                }
            } else if (entry & PTE_STANDBY_LIST) {
                NtPageListEntry sle{};
                if (BareMetalPageListStore::get().reclaimStandby(cr3Phys & PTE_PHYS_MASK, va, sle, false)) {
                    hmb_pagefile::HmbPagefileManager::get().freeSlot(sle.hmbSlot);
                }
                if (freePhysical && physAddr >= PFN_POOL_PHYS_BASE) {
                    BareMetalPfnAllocator::get().freePage(physAddr);
                }
            } else {
                uint32_t slotId = static_cast<uint32_t>((entry & PTE_SLOT_MASK) >> PTE_SLOT_SHIFT);
                hmb_pagefile::HmbPagefileManager::get().freeSlot(slotId);
            }
        } else if (freePhysical && hasBackingPfn && !(entry & PTE_SHARED_SECTION) && physAddr >= PFN_POOL_PHYS_BASE) {
            BareMetalPfnAllocator::get().freePage(physAddr);
        }

#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("invlpg (%0)" : : "r"(va) : "memory");
#endif
        return true;
    }

    /**
     * @brief Map a genuine hardware x86-64 2 MiB Large Page (PDE.PS = bit 7) into cr3Phys.
     */
    static bool mapLargePage2Mb(uint64_t cr3Phys, uint64_t va2Mb, uint64_t phys2Mb, uint64_t flags) noexcept {
        if (cr3Phys == 0 || (va2Mb & PAGE_MASK_2MB) != 0 || (phys2Mb & PAGE_MASK_2MB) != 0) return false;

        uint64_t savedCr0 = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %%cr0, %0" : "=r"(savedCr0));
        if (savedCr0 & (1ULL << 16)) {
            uint64_t wpOff = savedCr0 & ~(1ULL << 16);
            __asm__ __volatile__("mov %0, %%cr0" : : "r"(wpOff) : "memory");
        }
#endif
        struct Cr0WpRestore {
            uint64_t orig;
            ~Cr0WpRestore() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
                if (orig & (1ULL << 16)) {
                    __asm__ __volatile__("mov %0, %%cr0" : : "r"(orig) : "memory");
                }
#else
                (void)orig;
#endif
            }
        } wpRestore{savedCr0};

        uint64_t pml4Idx = (va2Mb >> 39) & 0x1FF;
        uint64_t pdptIdx = (va2Mb >> 30) & 0x1FF;
        uint64_t pdIdx   = (va2Mb >> 21) & 0x1FF;

        auto* pml4 = reinterpret_cast<uint64_t*>(cr3Phys & PTE_PHYS_MASK);
        if (!(pml4[pml4Idx] & PTE_PRESENT)) {
            uint64_t newPdpt = BareMetalPfnAllocator::get().allocatePage();
            if (!newPdpt) return false;
            pml4[pml4Idx] = newPdpt | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        } else {
            pml4[pml4Idx] |= (PTE_WRITABLE | PTE_USER);
        }

        auto* pdpt = reinterpret_cast<uint64_t*>(pml4[pml4Idx] & PTE_PHYS_MASK);
        if (!(pdpt[pdptIdx] & PTE_PRESENT)) {
            uint64_t newPd = BareMetalPfnAllocator::get().allocatePage();
            if (!newPd) return false;
            pdpt[pdptIdx] = newPd | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        } else if (pdpt[pdptIdx] & PTE_LARGE_PAGE) {
            return false;
        } else {
            pdpt[pdptIdx] |= (PTE_WRITABLE | PTE_USER);
        }

        auto* pd = reinterpret_cast<uint64_t*>(pdpt[pdptIdx] & PTE_PHYS_MASK);
        if (pd[pdIdx] & PTE_PRESENT) return false; // Slot already occupied

        pd[pdIdx] = (phys2Mb & 0x000FFFFFFFE00000ULL) | (flags & ~PTE_PHYS_MASK) | PTE_LARGE_PAGE | PTE_PRESENT;

#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("invlpg (%0)" : : "r"(va2Mb) : "memory");
        uint64_t currentCr3 = 0;
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(currentCr3));
        if ((currentCr3 & PTE_PHYS_MASK) == cr3Phys) {
            __asm__ __volatile__("mov %0, %%cr3" : : "r"(currentCr3) : "memory");
        }
#endif
        return true;
    }

    /**
     * @brief Unmap a hardware 2 MiB Large Page (PDE.PS == 1) and optionally reclaim all 512 frames.
     */
    static bool unmapLargePage2Mb(uint64_t cr3Phys, uint64_t va2Mb, bool freePhysical = true) noexcept {
        if (cr3Phys == 0 || (va2Mb & PAGE_MASK_2MB) != 0) return false;

        uint64_t savedCr0 = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %%cr0, %0" : "=r"(savedCr0));
        if (savedCr0 & (1ULL << 16)) {
            uint64_t wpOff = savedCr0 & ~(1ULL << 16);
            __asm__ __volatile__("mov %0, %%cr0" : : "r"(wpOff) : "memory");
        }
#endif
        struct Cr0WpRestore {
            uint64_t orig;
            ~Cr0WpRestore() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
                if (orig & (1ULL << 16)) {
                    __asm__ __volatile__("mov %0, %%cr0" : : "r"(orig) : "memory");
                }
#else
                (void)orig;
#endif
            }
        } wpRestore{savedCr0};

        uint64_t pml4Idx = (va2Mb >> 39) & 0x1FF;
        uint64_t pdptIdx = (va2Mb >> 30) & 0x1FF;
        uint64_t pdIdx   = (va2Mb >> 21) & 0x1FF;

        auto* pml4 = reinterpret_cast<uint64_t*>(cr3Phys & PTE_PHYS_MASK);
        if (!(pml4[pml4Idx] & PTE_PRESENT)) return false;
        auto* pdpt = reinterpret_cast<uint64_t*>(pml4[pml4Idx] & PTE_PHYS_MASK);
        if (!(pdpt[pdptIdx] & PTE_PRESENT) || (pdpt[pdptIdx] & PTE_LARGE_PAGE)) return false;
        auto* pd = reinterpret_cast<uint64_t*>(pdpt[pdptIdx] & PTE_PHYS_MASK);
        uint64_t entry = pd[pdIdx];
        if (!(entry & PTE_PRESENT) || !(entry & PTE_LARGE_PAGE)) return false;

        uint64_t phys2Mb = entry & 0x000FFFFFFFE00000ULL;
        pd[pdIdx] = 0ULL;
        if (freePhysical && phys2Mb >= PFN_POOL_PHYS_BASE) {
            BareMetalPfnAllocator::get().freeLargePage2Mb(phys2Mb);
        }

#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("invlpg (%0)" : : "r"(va2Mb) : "memory");
#endif
        return true;
    }

    /**
     * @brief Map a genuine hardware x86-64 1 GiB Huge Page (PDPTE.PS = bit 7) into cr3Phys.
     */
    static bool mapHugePage1Gb(uint64_t cr3Phys, uint64_t va1Gb, uint64_t phys1Gb, uint64_t flags) noexcept {
        if (cr3Phys == 0 || (va1Gb & PAGE_MASK_1GB) != 0 || (phys1Gb & PAGE_MASK_1GB) != 0) return false;

        uint64_t savedCr0 = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %%cr0, %0" : "=r"(savedCr0));
        if (savedCr0 & (1ULL << 16)) {
            uint64_t wpOff = savedCr0 & ~(1ULL << 16);
            __asm__ __volatile__("mov %0, %%cr0" : : "r"(wpOff) : "memory");
        }
#endif
        struct Cr0WpRestore {
            uint64_t orig;
            ~Cr0WpRestore() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
                if (orig & (1ULL << 16)) {
                    __asm__ __volatile__("mov %0, %%cr0" : : "r"(orig) : "memory");
                }
#else
                (void)orig;
#endif
            }
        } wpRestore{savedCr0};

        uint64_t pml4Idx = (va1Gb >> 39) & 0x1FF;
        uint64_t pdptIdx = (va1Gb >> 30) & 0x1FF;

        auto* pml4 = reinterpret_cast<uint64_t*>(cr3Phys & PTE_PHYS_MASK);
        if (!(pml4[pml4Idx] & PTE_PRESENT)) {
            uint64_t newPdpt = BareMetalPfnAllocator::get().allocatePage();
            if (!newPdpt) return false;
            pml4[pml4Idx] = newPdpt | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        } else {
            pml4[pml4Idx] |= (PTE_WRITABLE | PTE_USER);
        }
        auto* pdpt = reinterpret_cast<uint64_t*>(pml4[pml4Idx] & PTE_PHYS_MASK);
        if (pdpt[pdptIdx] & PTE_PRESENT) return false; // PDPT slot already occupied

        pdpt[pdptIdx] = (phys1Gb & 0x000FFFFFC0000000ULL) | (flags & ~PTE_PHYS_MASK) | PTE_LARGE_PAGE | PTE_PRESENT;

#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("invlpg (%0)" : : "r"(va1Gb) : "memory");
        uint64_t currentCr3 = 0;
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(currentCr3));
        if ((currentCr3 & PTE_PHYS_MASK) == (cr3Phys & PTE_PHYS_MASK)) {
            __asm__ __volatile__("mov %0, %%cr3" : : "r"(currentCr3) : "memory");
        }
#endif
        return true;
    }

    /**
     * @brief Unmap a hardware 1 GiB Huge Page (PDPTE.PS == 1) and reclaim the 1 GiB arena.
     */
    static bool unmapHugePage1Gb(uint64_t cr3Phys, uint64_t va1Gb, bool freePhysical = true) noexcept {
        if (cr3Phys == 0 || (va1Gb & PAGE_MASK_1GB) != 0) return false;

        uint64_t savedCr0 = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %%cr0, %0" : "=r"(savedCr0));
        if (savedCr0 & (1ULL << 16)) {
            uint64_t wpOff = savedCr0 & ~(1ULL << 16);
            __asm__ __volatile__("mov %0, %%cr0" : : "r"(wpOff) : "memory");
        }
#endif
        struct Cr0WpRestore {
            uint64_t orig;
            ~Cr0WpRestore() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
                if (orig & (1ULL << 16)) {
                    __asm__ __volatile__("mov %0, %%cr0" : : "r"(orig) : "memory");
                }
#else
                (void)orig;
#endif
            }
        } wpRestore{savedCr0};

        uint64_t pml4Idx = (va1Gb >> 39) & 0x1FF;
        uint64_t pdptIdx = (va1Gb >> 30) & 0x1FF;
        auto* pml4 = reinterpret_cast<uint64_t*>(cr3Phys & PTE_PHYS_MASK);
        if (!(pml4[pml4Idx] & PTE_PRESENT)) return false;
        auto* pdpt = reinterpret_cast<uint64_t*>(pml4[pml4Idx] & PTE_PHYS_MASK);
        uint64_t entry = pdpt[pdptIdx];
        if (!(entry & PTE_PRESENT) || !(entry & PTE_LARGE_PAGE)) return false;

        uint64_t phys1Gb = entry & 0x000FFFFFC0000000ULL;
        pdpt[pdptIdx] = 0ULL;
        if (freePhysical) {
            BareMetalPfnAllocator::get().freeHugePage1Gb(phys1Gb);
        }
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("invlpg (%0)" : : "r"(va1Gb) : "memory");
        uint64_t currentCr3 = 0;
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(currentCr3));
        if ((currentCr3 & PTE_PHYS_MASK) == (cr3Phys & PTE_PHYS_MASK)) {
            __asm__ __volatile__("mov %0, %%cr3" : : "r"(currentCr3) : "memory");
        }
#endif
        return true;
    }

    /**
     * @brief Write an arbitrary raw 64-bit leaf PTE (used for PTE_DEMAND_ZERO, PTE_GUARD,
     *        or CoW replacement), allocating intermediate page tables if absent.
     */
    static bool setRawLeafPte(uint64_t cr3Phys, uint64_t va, uint64_t rawPte) noexcept {
        if (cr3Phys == 0) return false;
        va &= ~PAGE_MASK_4KB;

        uint64_t savedCr0 = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %%cr0, %0" : "=r"(savedCr0));
        if (savedCr0 & (1ULL << 16)) {
            uint64_t wpOff = savedCr0 & ~(1ULL << 16);
            __asm__ __volatile__("mov %0, %%cr0" : : "r"(wpOff) : "memory");
        }
#endif
        struct Cr0WpRestore {
            uint64_t orig;
            ~Cr0WpRestore() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
                if (orig & (1ULL << 16)) {
                    __asm__ __volatile__("mov %0, %%cr0" : : "r"(orig) : "memory");
                }
#else
                (void)orig;
#endif
            }
        } wpRestore{savedCr0};

        uint64_t pml4Idx = (va >> 39) & 0x1FF;
        uint64_t pdptIdx = (va >> 30) & 0x1FF;
        uint64_t pdIdx   = (va >> 21) & 0x1FF;
        uint64_t ptIdx   = (va >> 12) & 0x1FF;

        auto* pml4 = reinterpret_cast<uint64_t*>(cr3Phys & PTE_PHYS_MASK);
        if (!(pml4[pml4Idx] & PTE_PRESENT)) {
            uint64_t newPdpt = BareMetalPfnAllocator::get().allocatePage();
            if (!newPdpt) return false;
            pml4[pml4Idx] = newPdpt | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        }
        auto* pdpt = reinterpret_cast<uint64_t*>(pml4[pml4Idx] & PTE_PHYS_MASK);
        if (!(pdpt[pdptIdx] & PTE_PRESENT)) {
            uint64_t newPd = BareMetalPfnAllocator::get().allocatePage();
            if (!newPd) return false;
            pdpt[pdptIdx] = newPd | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        } else if (pdpt[pdptIdx] & PTE_LARGE_PAGE) {
            return false;
        }
        auto* pd = reinterpret_cast<uint64_t*>(pdpt[pdptIdx] & PTE_PHYS_MASK);
        if (!(pd[pdIdx] & PTE_PRESENT)) {
            uint64_t newPt = BareMetalPfnAllocator::get().allocatePage();
            if (!newPt) return false;
            pd[pdIdx] = newPt | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        } else if (pd[pdIdx] & PTE_LARGE_PAGE) {
            return false;
        }
        auto* pt = reinterpret_cast<uint64_t*>(pd[pdIdx] & PTE_PHYS_MASK);
        pt[ptIdx] = rawPte;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("invlpg (%0)" : : "r"(va) : "memory");
#endif
        return true;
    }

    /**
     * @brief Resolve a virtual address to its backing physical address.
     */
    static uint64_t getPhysicalAddress(uint64_t cr3Phys, uint64_t va) noexcept {
        if (cr3Phys == 0) return 0;
        uint64_t pml4Idx = (va >> 39) & 0x1FF;
        uint64_t pdptIdx = (va >> 30) & 0x1FF;
        uint64_t pdIdx   = (va >> 21) & 0x1FF;
        uint64_t ptIdx   = (va >> 12) & 0x1FF;

        auto* pml4 = reinterpret_cast<uint64_t*>(cr3Phys);
        if (!(pml4[pml4Idx] & PTE_PRESENT)) return 0;

        auto* pdpt = reinterpret_cast<uint64_t*>(pml4[pml4Idx] & PTE_PHYS_MASK);
        if (!(pdpt[pdptIdx] & PTE_PRESENT)) return 0;
        if (pdpt[pdptIdx] & PTE_LARGE_PAGE) {
            return (pdpt[pdptIdx] & 0x000FFFFFC0000000ULL) | (va & 0x3FFFFFFFULL);
        }

        auto* pd = reinterpret_cast<uint64_t*>(pdpt[pdptIdx] & PTE_PHYS_MASK);
        if (!(pd[pdIdx] & PTE_PRESENT)) return 0;
        if (pd[pdIdx] & PTE_LARGE_PAGE) {
            return (pd[pdIdx] & 0x000FFFFFFFE00000ULL) | (va & 0x1FFFFFULL);
        }

        auto* pt = reinterpret_cast<uint64_t*>(pd[pdIdx] & PTE_PHYS_MASK);
        if (!(pt[ptIdx] & PTE_PRESENT)) return 0;

        return (pt[ptIdx] & PTE_PHYS_MASK) | (va & PAGE_MASK_4KB);
    }

    /**
     * @brief Retrieve raw 64-bit PTE entry for a virtual address (present or transition).
     */
    static uint64_t getRawPte(uint64_t cr3Phys, uint64_t va) noexcept {
        if (cr3Phys == 0) return 0;
        uint64_t pml4Idx = (va >> 39) & 0x1FF;
        uint64_t pdptIdx = (va >> 30) & 0x1FF;
        uint64_t pdIdx   = (va >> 21) & 0x1FF;
        uint64_t ptIdx   = (va >> 12) & 0x1FF;

        auto* pml4 = reinterpret_cast<uint64_t*>(cr3Phys);
        if (!(pml4[pml4Idx] & PTE_PRESENT)) return 0;

        auto* pdpt = reinterpret_cast<uint64_t*>(pml4[pml4Idx] & PTE_PHYS_MASK);
        if (!(pdpt[pdptIdx] & PTE_PRESENT)) return 0;
        if (pdpt[pdptIdx] & PTE_LARGE_PAGE) return pdpt[pdptIdx];

        auto* pd = reinterpret_cast<uint64_t*>(pdpt[pdptIdx] & PTE_PHYS_MASK);
        if (!(pd[pdIdx] & PTE_PRESENT)) return 0;
        if (pd[pdIdx] & PTE_LARGE_PAGE) return pd[pdIdx];

        auto* pt = reinterpret_cast<uint64_t*>(pd[pdIdx] & PTE_PHYS_MASK);
        return pt[ptIdx];
    }

    /**
     * @brief Milestone 138: Atomically query and optionally clear hardware x86-64 PTE_DIRTY (Bit 6)
     *        for live Win32 MEM_WRITE_WATCH (GetWriteWatch / ResetWriteWatch) with INVLPG!
     */
    static bool queryAndResetPteDirtyBit(uint64_t cr3Phys, uint64_t va, bool clearDirty) noexcept {
        if (cr3Phys == 0) return false;
        uint64_t pml4Idx = (va >> 39) & 0x1FF;
        uint64_t pdptIdx = (va >> 30) & 0x1FF;
        uint64_t pdIdx   = (va >> 21) & 0x1FF;
        uint64_t ptIdx   = (va >> 12) & 0x1FF;

        auto* pml4 = reinterpret_cast<uint64_t*>(cr3Phys & PTE_PHYS_MASK);
        if (!(pml4[pml4Idx] & PTE_PRESENT)) return false;
        auto* pdpt = reinterpret_cast<uint64_t*>(pml4[pml4Idx] & PTE_PHYS_MASK);
        if (!(pdpt[pdptIdx] & PTE_PRESENT) || (pdpt[pdptIdx] & PTE_LARGE_PAGE)) return false;
        auto* pd = reinterpret_cast<uint64_t*>(pdpt[pdptIdx] & PTE_PHYS_MASK);
        if (!(pd[pdIdx] & PTE_PRESENT) || (pd[pdIdx] & PTE_LARGE_PAGE)) return false;
        auto* pt = reinterpret_cast<uint64_t*>(pd[pdIdx] & PTE_PHYS_MASK);

        uint64_t cur = pt[ptIdx];
        if ((cur & PTE_PRESENT) == 0ULL) return false;
        bool wasDirty = (cur & PTE_DIRTY) != 0ULL;
        if (clearDirty && wasDirty) {
            uint64_t savedCr0 = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            __asm__ __volatile__("mov %%cr0, %0" : "=r"(savedCr0));
            if (savedCr0 & (1ULL << 16)) {
                uint64_t wpOff = savedCr0 & ~(1ULL << 16);
                __asm__ __volatile__("mov %0, %%cr0" : : "r"(wpOff) : "memory");
            }
#endif
            pt[ptIdx] = cur & ~PTE_DIRTY;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            __asm__ __volatile__("invlpg (%0)" : : "r"(va) : "memory");
            if (savedCr0 & (1ULL << 16)) {
                __asm__ __volatile__("mov %0, %%cr0" : : "r"(savedCr0) : "memory");
            }
#else
            (void)savedCr0;
#endif
        }
        return wasDirty;
    }

    /**
     * @brief Encode an HMB 2.0 Transition PTE (P=0, PTE_TRANSITION=1, SlotId embedded),
     *        preserving exact per-page protection bits (WRITABLE, USER, NO_EXECUTE, COW).
     */
    static bool setTransitionPte(uint64_t cr3Phys, uint64_t va, uint32_t slotId) noexcept {
        if (cr3Phys == 0) return false;
        uint64_t pml4Idx = (va >> 39) & 0x1FF;
        uint64_t pdptIdx = (va >> 30) & 0x1FF;
        uint64_t pdIdx   = (va >> 21) & 0x1FF;
        uint64_t ptIdx   = (va >> 12) & 0x1FF;

        uint64_t savedCr0 = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %%cr0, %0" : "=r"(savedCr0));
        if (savedCr0 & (1ULL << 16)) {
            uint64_t wpOff = savedCr0 & ~(1ULL << 16);
            __asm__ __volatile__("mov %0, %%cr0" : : "r"(wpOff) : "memory");
        }
#endif
        struct Cr0WpRestore {
            uint64_t orig;
            ~Cr0WpRestore() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
                if (orig & (1ULL << 16)) {
                    __asm__ __volatile__("mov %0, %%cr0" : : "r"(orig) : "memory");
                }
#else
                (void)orig;
#endif
            }
        } wpRestore{savedCr0};

        auto* pml4 = reinterpret_cast<uint64_t*>(cr3Phys & PTE_PHYS_MASK);
        if (!(pml4[pml4Idx] & PTE_PRESENT)) return false;

        auto* pdpt = reinterpret_cast<uint64_t*>(pml4[pml4Idx] & PTE_PHYS_MASK);
        if (!(pdpt[pdptIdx] & PTE_PRESENT) || (pdpt[pdptIdx] & PTE_LARGE_PAGE)) return false;

        auto* pd = reinterpret_cast<uint64_t*>(pdpt[pdptIdx] & PTE_PHYS_MASK);
        if (!(pd[pdIdx] & PTE_PRESENT) || (pd[pdIdx] & PTE_LARGE_PAGE)) return false;

        auto* pt = reinterpret_cast<uint64_t*>(pd[pdIdx] & PTE_PHYS_MASK);
        uint64_t cur = pt[ptIdx];
        uint64_t preservedProt = cur & (PTE_WRITABLE | PTE_USER | PTE_NO_EXECUTE | PTE_COW);
        if (preservedProt == 0) preservedProt = PTE_USER | PTE_WRITABLE | PTE_NO_EXECUTE;
        pt[ptIdx] = ((static_cast<uint64_t>(slotId) << PTE_SLOT_SHIFT) & PTE_SLOT_MASK)
                  | PTE_TRANSITION
                  | preservedProt;

#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("invlpg (%0)" : : "r"(va) : "memory");
#endif
        return true;
    }

    /**
     * @brief Allocate a brand-new 4KB physical PML4 page for an isolated Ring-3 process,
     *        cloning kernel/MMIO mappings from kernelCr3Phys while clearing private user PML4[1].
     */
    static uint64_t cloneKernelPml4(uint64_t kernelCr3Phys) noexcept {
        if (kernelCr3Phys == 0) return 0;
        uint64_t newCr3Phys = BareMetalPfnAllocator::get().allocatePage();
        if (newCr3Phys == 0) return 0;

        const auto* srcPml4 = reinterpret_cast<const uint64_t*>(kernelCr3Phys);
        auto* dstPml4 = reinterpret_cast<uint64_t*>(newCr3Phys);
        for (size_t i = 0; i < 512; ++i) {
            dstPml4[i] = srcPml4[i];
        }
        // Clear PML4[1] (0x00000080'00000000 .. 0x000000FF'FFFFFFFF) for isolated per-process user space
        dstPml4[1] = 0;
        return newCr3Phys;
    }

    /**
     * @brief Reclaim ALL private user pages (leaf PFNs + PT/PD/PDPT under PML4[1]) and the PML4 frame itself.
     *        MUST be called AFTER switching hardware CR3 away from procCr3!
     * @return Total number of 4KB PFN pages freed back to BareMetalPfnAllocator.
     */
    static size_t destroyProcessPml4(uint64_t procCr3) noexcept {
        if (procCr3 == 0) return 0;
        auto& pfn = BareMetalPfnAllocator::get();
        size_t reclaimed = 0;
        auto* pml4 = reinterpret_cast<uint64_t*>(procCr3 & PTE_PHYS_MASK);
        if (pml4[1] & PTE_PRESENT) {
            uint64_t pdptPhys = pml4[1] & PTE_PHYS_MASK;
            auto* pdpt = reinterpret_cast<uint64_t*>(pdptPhys);
            for (size_t i = 0; i < 512; ++i) {
                if (!(pdpt[i] & PTE_PRESENT)) continue;
                if (pdpt[i] & PTE_LARGE_PAGE) {
                    uint64_t huge1GbPhys = pdpt[i] & 0x000FFFFFC0000000ULL;
                    pdpt[i] = 0;
                    pfn.freeHugePage1Gb(huge1GbPhys);
                    continue;
                }
                uint64_t pdPhys = pdpt[i] & PTE_PHYS_MASK;
                auto* pd = reinterpret_cast<uint64_t*>(pdPhys);
                for (size_t j = 0; j < 512; ++j) {
                    if (!(pd[j] & PTE_PRESENT)) continue;
                    if (pd[j] & PTE_LARGE_PAGE) {
                        uint64_t largePhys = pd[j] & 0x000FFFFFFFE00000ULL;
                        pd[j] = 0;
                        if (largePhys >= PFN_POOL_PHYS_BASE) {
                            pfn.freeLargePage2Mb(largePhys);
                            reclaimed += PAGES_PER_2MB;
                        }
                        continue;
                    }
                    uint64_t ptPhys = pd[j] & PTE_PHYS_MASK;
                    auto* pt = reinterpret_cast<uint64_t*>(ptPhys);
                    for (size_t k = 0; k < 512; ++k) {
                        uint64_t entry = pt[k];
                        if (entry != 0) {
                            uint64_t pageVa = (1ULL << 39) | (static_cast<uint64_t>(i) << 30) |
                                              (static_cast<uint64_t>(j) << 21) | (static_cast<uint64_t>(k) << 12);
                            pt[k] = 0;
                            if ((entry & PTE_PRESENT) == 0 && (entry & PTE_TRANSITION) != 0) {
                                if (entry & PTE_MODIFIED_LIST) {
                                    NtPageListEntry mle{};
                                    BareMetalPageListStore::get().reclaimModified(procCr3 & PTE_PHYS_MASK, pageVa, mle, false);
                                    uint64_t lp = entry & PTE_PHYS_MASK;
                                    if (lp >= PFN_POOL_PHYS_BASE) { pfn.freePage(lp); reclaimed++; }
                                } else if (entry & PTE_STANDBY_LIST) {
                                    NtPageListEntry sle{};
                                    if (BareMetalPageListStore::get().reclaimStandby(procCr3 & PTE_PHYS_MASK, pageVa, sle, false)) {
                                        hmb_pagefile::HmbPagefileManager::get().freeSlot(sle.hmbSlot);
                                    }
                                    uint64_t lp = entry & PTE_PHYS_MASK;
                                    if (lp >= PFN_POOL_PHYS_BASE) { pfn.freePage(lp); reclaimed++; }
                                } else {
                                    // Zero-Leak HMB Teardown: reclaim swapped-out HMB slot & Z-Swap frame!
                                    uint32_t slotId = static_cast<uint32_t>((entry & PTE_SLOT_MASK) >> PTE_SLOT_SHIFT);
                                    hmb_pagefile::HmbPagefileManager::get().freeSlot(slotId);
                                }
                            } else {
                                uint64_t leafPhys = entry & PTE_PHYS_MASK;
                                bool hasBackingPfn = ((entry & PTE_PRESENT) != 0 || ((entry & PTE_GUARD) != 0 && (entry & PTE_DEMAND_ZERO) == 0));
                                if (hasBackingPfn && !(entry & PTE_SHARED_SECTION) && leafPhys >= PFN_POOL_PHYS_BASE) {
                                    pfn.freePage(leafPhys);
                                    reclaimed++;
                                }
                            }
                        }
                    }
                    pd[j] = 0;
                    pfn.freePage(ptPhys);
                    reclaimed++;
                }
                pdpt[i] = 0;
                pfn.freePage(pdPhys);
                reclaimed++;
            }
            pml4[1] = 0;
            pfn.freePage(pdptPhys);
            reclaimed++;
        }
        pfn.freePage(procCr3 & PTE_PHYS_MASK);
        reclaimed++;
        return reclaimed;
    }

    // ========================================================================
    // Milestone 65: Private <4 GiB WoW64 PDPT0 Page-Table Primitives (uPml4[0])
    // ========================================================================

    static uint64_t createWow64LowPdpt0(uint64_t kusdPte, size_t& outTablePages) noexcept {
        outTablePages = 0;
        auto& pfn = BareMetalPfnAllocator::get();
        uint64_t pdpt0Phys = pfn.allocatePage();
        if (pdpt0Phys == 0) return 0;
        outTablePages++;

        // Seed canonical Read-Only KUSER_SHARED_DATA @ 0x7FFE0000 into private WoW64 PDPT0
        if ((kusdPte & PTE_PRESENT) != 0) {
            constexpr uint32_t kusdVa = 0x7FFE0000u;
            uint64_t pdptIdx = (static_cast<uint64_t>(kusdVa) >> 30) & 0x1FFULL; // 1
            uint64_t pdIdx   = (static_cast<uint64_t>(kusdVa) >> 21) & 0x1FFULL; // 511
            uint64_t ptIdx   = (static_cast<uint64_t>(kusdVa) >> 12) & 0x1FFULL; // 480
            uint64_t pdPhys  = pfn.allocatePage();
            uint64_t ptPhys  = pfn.allocatePage();
            if (pdPhys == 0 || ptPhys == 0) {
                if (ptPhys) pfn.freePage(ptPhys);
                if (pdPhys) pfn.freePage(pdPhys);
                pfn.freePage(pdpt0Phys);
                outTablePages = 0;
                return 0;
            }
            outTablePages += 2;
            auto* pdpt = reinterpret_cast<uint64_t*>(pdpt0Phys);
            auto* pd   = reinterpret_cast<uint64_t*>(pdPhys);
            auto* pt   = reinterpret_cast<uint64_t*>(ptPhys);
            pt[ptIdx]    = kusdPte;
            pd[pdIdx]    = (ptPhys & PTE_PHYS_MASK) | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
            pdpt[pdptIdx]= (pdPhys & PTE_PHYS_MASK) | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        }
        return pdpt0Phys;
    }

    static bool mapWow64LowPage(uint64_t pdpt0Phys, uint32_t va32, uint64_t leafPhys, uint64_t flags, size_t& outTablePages) noexcept {
        if (pdpt0Phys == 0 || leafPhys == 0) return false;
        // Never allow overwriting canonical KUSER_SHARED_DATA @ 0x7FFE0000
        if (va32 >= 0x7FFE0000u && va32 < 0x7FFF0000u) return false;
        auto& pfn = BareMetalPfnAllocator::get();

        uint64_t va = static_cast<uint64_t>(va32) & ~PAGE_MASK_4KB;
        uint64_t pdptIdx = (va >> 30) & 0x3ULL;
        uint64_t pdIdx   = (va >> 21) & 0x1FFULL;
        uint64_t ptIdx   = (va >> 12) & 0x1FFULL;

        auto* pdpt = reinterpret_cast<uint64_t*>(pdpt0Phys & PTE_PHYS_MASK);
        if (!(pdpt[pdptIdx] & PTE_PRESENT)) {
            uint64_t pdPhys = pfn.allocatePage();
            if (pdPhys == 0) return false;
            pdpt[pdptIdx] = (pdPhys & PTE_PHYS_MASK) | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
            outTablePages++;
        }
        auto* pd = reinterpret_cast<uint64_t*>(pdpt[pdptIdx] & PTE_PHYS_MASK);
        if (!(pd[pdIdx] & PTE_PRESENT)) {
            uint64_t ptPhys = pfn.allocatePage();
            if (ptPhys == 0) return false;
            pd[pdIdx] = (ptPhys & PTE_PHYS_MASK) | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
            outTablePages++;
        }
        auto* pt = reinterpret_cast<uint64_t*>(pd[pdIdx] & PTE_PHYS_MASK);
        pt[ptIdx] = (leafPhys & PTE_PHYS_MASK) | (flags | PTE_PRESENT | PTE_USER);
        return true;
    }

    static uint64_t getWow64LowPte(uint64_t pdpt0Phys, uint32_t va32) noexcept {
        if (pdpt0Phys == 0) return 0;
        uint64_t va = static_cast<uint64_t>(va32) & ~PAGE_MASK_4KB;
        const auto* pdpt = reinterpret_cast<const uint64_t*>(pdpt0Phys & PTE_PHYS_MASK);
        uint64_t e1 = pdpt[(va >> 30) & 0x3ULL];
        if (!(e1 & PTE_PRESENT) || (e1 & PTE_LARGE_PAGE)) return 0;
        const auto* pd = reinterpret_cast<const uint64_t*>(e1 & PTE_PHYS_MASK);
        uint64_t e2 = pd[(va >> 21) & 0x1FFULL];
        if (!(e2 & PTE_PRESENT) || (e2 & PTE_LARGE_PAGE)) return 0;
        const auto* pt = reinterpret_cast<const uint64_t*>(e2 & PTE_PHYS_MASK);
        return pt[(va >> 12) & 0x1FFULL];
    }

    static bool protectWow64LowPage(uint64_t pdpt0Phys, uint32_t va32, uint32_t newWin32Prot, uint32_t& outOldProt) noexcept {
        if (pdpt0Phys == 0 || (va32 >= 0x7FFE0000u && va32 < 0x7FFF0000u)) return false;
        uint64_t va = static_cast<uint64_t>(va32) & ~PAGE_MASK_4KB;
        auto* pdpt = reinterpret_cast<uint64_t*>(pdpt0Phys & PTE_PHYS_MASK);
        uint64_t e1 = pdpt[(va >> 30) & 0x3ULL];
        if (!(e1 & PTE_PRESENT) || (e1 & PTE_LARGE_PAGE)) return false;
        auto* pd = reinterpret_cast<uint64_t*>(e1 & PTE_PHYS_MASK);
        uint64_t e2 = pd[(va >> 21) & 0x1FFULL];
        if (!(e2 & PTE_PRESENT) || (e2 & PTE_LARGE_PAGE)) return false;
        auto* pt = reinterpret_cast<uint64_t*>(e2 & PTE_PHYS_MASK);
        uint64_t cur = pt[(va >> 12) & 0x1FFULL];
        if (!(cur & PTE_PRESENT)) return false;

        bool wasW = (cur & PTE_WRITABLE) != 0;
        bool wasX = (cur & PTE_NO_EXECUTE) == 0;
        outOldProt = wasX ? (wasW ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ)
                          : (wasW ? PAGE_READWRITE : PAGE_READONLY);

        uint64_t next = (cur & PTE_PHYS_MASK) | PTE_PRESENT | PTE_USER;
        if (newWin32Prot == PAGE_READWRITE || newWin32Prot == PAGE_EXECUTE_READWRITE) next |= PTE_WRITABLE;
        if (newWin32Prot == PAGE_READONLY || newWin32Prot == PAGE_READWRITE || newWin32Prot == PAGE_NOACCESS) next |= PTE_NO_EXECUTE;
        if (newWin32Prot == PAGE_NOACCESS) next &= ~PTE_PRESENT;
        pt[(va >> 12) & 0x1FFULL] = next;
        return true;
    }

    static bool unmapAndFreeWow64LowPage(uint64_t pdpt0Phys, uint32_t va32, uint64_t kusdPhys) noexcept {
        if (pdpt0Phys == 0 || (va32 >= 0x7FFE0000u && va32 < 0x7FFF0000u)) return false;
        uint64_t va = static_cast<uint64_t>(va32) & ~PAGE_MASK_4KB;
        auto* pdpt = reinterpret_cast<uint64_t*>(pdpt0Phys & PTE_PHYS_MASK);
        uint64_t e1 = pdpt[(va >> 30) & 0x3ULL];
        if (!(e1 & PTE_PRESENT) || (e1 & PTE_LARGE_PAGE)) return false;
        auto* pd = reinterpret_cast<uint64_t*>(e1 & PTE_PHYS_MASK);
        uint64_t e2 = pd[(va >> 21) & 0x1FFULL];
        if (!(e2 & PTE_PRESENT) || (e2 & PTE_LARGE_PAGE)) return false;
        auto* pt = reinterpret_cast<uint64_t*>(e2 & PTE_PHYS_MASK);
        uint64_t idx = (va >> 12) & 0x1FFULL;
        uint64_t cur = pt[idx];
        if (cur == 0) return false;
        pt[idx] = 0;
        uint64_t leafPhys = cur & PTE_PHYS_MASK;
        if (leafPhys >= PFN_POOL_PHYS_BASE && leafPhys != kusdPhys && !(cur & PTE_SHARED_SECTION)) {
            BareMetalPfnAllocator::get().freePage(leafPhys);
            return true;
        }
        return false;
    }

    static size_t destroyWow64LowPdpt0(uint64_t pdpt0Phys, uint64_t kusdPhys) noexcept {
        if (pdpt0Phys == 0) return 0;
        auto& pfn = BareMetalPfnAllocator::get();
        size_t reclaimed = 0;
        auto* pdpt = reinterpret_cast<uint64_t*>(pdpt0Phys & PTE_PHYS_MASK);
        for (size_t i = 0; i < 4; ++i) {
            if (!(pdpt[i] & PTE_PRESENT) || (pdpt[i] & PTE_LARGE_PAGE)) continue;
            uint64_t pdPhys = pdpt[i] & PTE_PHYS_MASK;
            auto* pd = reinterpret_cast<uint64_t*>(pdPhys);
            for (size_t j = 0; j < 512; ++j) {
                if (!(pd[j] & PTE_PRESENT) || (pd[j] & PTE_LARGE_PAGE)) continue;
                uint64_t ptPhys = pd[j] & PTE_PHYS_MASK;
                auto* pt = reinterpret_cast<uint64_t*>(ptPhys);
                for (size_t k = 0; k < 512; ++k) {
                    uint64_t entry = pt[k];
                    if (entry != 0) {
                        pt[k] = 0;
                        uint64_t leafPhys = entry & PTE_PHYS_MASK;
                        if (leafPhys >= PFN_POOL_PHYS_BASE && leafPhys != kusdPhys && !(entry & PTE_SHARED_SECTION)) {
                            pfn.freePage(leafPhys);
                            reclaimed++;
                        }
                    }
                }
                pd[j] = 0;
                pfn.freePage(ptPhys);
                reclaimed++;
            }
            pdpt[i] = 0;
            pfn.freePage(pdPhys);
            reclaimed++;
        }
        pfn.freePage(pdpt0Phys & PTE_PHYS_MASK);
        reclaimed++;
        return reclaimed;
    }

    /**
     * @brief Allocate distinct physical PFN pages and map [vaBase, vaBase + sizeBytes)
     *        into the target process's private CR3 page table.
     */
    static bool mapPrivateUserRange(uint64_t cr3Phys, uint64_t vaBase, size_t sizeBytes, uint64_t flags) noexcept {
        if (cr3Phys == 0 || sizeBytes == 0) return false;
        uint64_t startVa = vaBase & ~PAGE_MASK_4KB;
        size_t alignedSize = (sizeBytes + PAGE_MASK_4KB) & ~PAGE_MASK_4KB;
        for (uint64_t offset = 0; offset < alignedSize; offset += PAGE_SIZE_4KB) {
            uint64_t phys = BareMetalPfnAllocator::get().allocatePage();
            if (phys == 0) return false;
            if (!mapVirtualPage(cr3Phys, startVa + offset, phys, flags)) {
                return false;
            }
        }
        return true;
    }

    /**
     * @brief MmMapIoSpaceEx: Map a physical PCIe/MMIO BAR into the canonical high-half
     *        supervisor-only MMIO aperture (PML4[500] @ 0xFFFFFA00'00000000) with
     *        selectable hardware caching (MMIO_CACHE_UC / MMIO_CACHE_WB / MMIO_CACHE_WC via PAT4).
     */
    static uint64_t mapKernelMmioEx(uint64_t physAddr, size_t sizeBytes, uint32_t cacheType) noexcept {
        if (physAddr == 0 || sizeBytes == 0) return 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint64_t cr3 = 0;
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
        uint64_t cr3Phys = cr3 & PTE_PHYS_MASK;
        if (cr3Phys == 0) return 0;

        static uint64_t s_nextMmioVa = 0xFFFFFA00'00000000ULL; // PML4[500] canonical high-half MMIO window
        uint64_t physPage = physAddr & ~PAGE_MASK_4KB;
        uint64_t pageOff  = physAddr & PAGE_MASK_4KB;
        size_t totalLen   = (static_cast<size_t>(pageOff) + sizeBytes + PAGE_MASK_4KB) & ~PAGE_MASK_4KB;
        uint64_t vaBase   = s_nextMmioVa;
        s_nextMmioVa     += (static_cast<uint64_t>(totalLen) + 0xFFFFULL) & ~0xFFFFULL;

        uint64_t cacheBits = (cacheType == MMIO_CACHE_WC) ? PTE_PAT_4KB
                           : (cacheType == MMIO_CACHE_WB) ? 0ULL
                                                          : (PTE_PCD | PTE_PWT);

        uint64_t savedCr0 = 0;
        __asm__ __volatile__("mov %%cr0, %0" : "=r"(savedCr0));
        if (savedCr0 & (1ULL << 16)) {
            uint64_t wpOff = savedCr0 & ~(1ULL << 16);
            __asm__ __volatile__("mov %0, %%cr0" : : "r"(wpOff) : "memory");
        }
        struct Cr0WpRestore {
            uint64_t orig;
            ~Cr0WpRestore() noexcept {
                if (orig & (1ULL << 16)) {
                    __asm__ __volatile__("mov %0, %%cr0" : : "r"(orig) : "memory");
                }
            }
        } wpRestore{savedCr0};

        auto* pml4 = reinterpret_cast<uint64_t*>(cr3Phys);
        for (size_t off = 0; off < totalLen; off += PAGE_SIZE_4KB) {
            uint64_t va = vaBase + off;
            uint64_t pa = physPage + off;
            uint64_t pml4Idx = (va >> 39) & 0x1FF;
            uint64_t pdptIdx = (va >> 30) & 0x1FF;
            uint64_t pdIdx   = (va >> 21) & 0x1FF;
            uint64_t ptIdx   = (va >> 12) & 0x1FF;

            if (!(pml4[pml4Idx] & PTE_PRESENT)) {
                uint64_t newPdpt = BareMetalPfnAllocator::get().allocatePage();
                if (!newPdpt) return 0;
                pml4[pml4Idx] = newPdpt | PTE_PRESENT | PTE_WRITABLE; // Ring-0 only
            }
            auto* pdpt = reinterpret_cast<uint64_t*>(pml4[pml4Idx] & PTE_PHYS_MASK);
            if (!(pdpt[pdptIdx] & PTE_PRESENT)) {
                uint64_t newPd = BareMetalPfnAllocator::get().allocatePage();
                if (!newPd) return 0;
                pdpt[pdptIdx] = newPd | PTE_PRESENT | PTE_WRITABLE;
            }
            auto* pd = reinterpret_cast<uint64_t*>(pdpt[pdptIdx] & PTE_PHYS_MASK);
            if (!(pd[pdIdx] & PTE_PRESENT)) {
                uint64_t newPt = BareMetalPfnAllocator::get().allocatePage();
                if (!newPt) return 0;
                pd[pdIdx] = newPt | PTE_PRESENT | PTE_WRITABLE;
            }
            auto* pt = reinterpret_cast<uint64_t*>(pd[pdIdx] & PTE_PHYS_MASK);
            pt[ptIdx] = pa | PTE_PRESENT | PTE_WRITABLE | cacheBits | PTE_NO_EXECUTE;
            __asm__ __volatile__("invlpg (%0)" : : "r"(va) : "memory");
        }
        __asm__ __volatile__("mov %0, %%cr3" : : "r"(cr3) : "memory");
        return vaBase + pageOff;
#else
        (void)sizeBytes; (void)cacheType;
        return physAddr;
#endif
    }

    /**
     * @brief Zero-PFN-consumption transient cache-aware MMIO mapping window under PML4[500]
     *        at 0xFFFFFA00'20000000 (up to 64 KiB) backed by static .bss page tables so
     *        MmMapIoSpaceEx(PAGE_WRITECOMBINE / PAGE_NOCACHE) + MmUnmapIoSpace leaves FreePFN invariant.
     */
    static uint64_t mapKernelMmioExStatic(
        uint64_t physAddr,
        size_t sizeBytes,
        uint32_t cacheType,
        uint64_t* outFirstPte = nullptr
    ) noexcept {
        if (physAddr == 0 || sizeBytes == 0) return 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        alignas(4096) static uint64_t s_staticPdpt[512]{};
        alignas(4096) static uint64_t s_staticPd[512]{};
        alignas(4096) static uint64_t s_staticPt[512]{};
        static volatile uint32_t s_slotCursor = 0u;

        uint64_t physPage = physAddr & ~PAGE_MASK_4KB;
        uint64_t pageOff  = physAddr & PAGE_MASK_4KB;
        size_t pageCount  = (static_cast<size_t>(pageOff) + sizeBytes + PAGE_MASK_4KB) >> PAGE_SHIFT_4KB;
        if (pageCount == 0u || pageCount > 16u) return 0;

        uint64_t cr3 = 0;
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
        uint64_t cr3Phys = cr3 & PTE_PHYS_MASK;
        if (cr3Phys == 0) return 0;

        uint32_t baseSlot = (__atomic_fetch_add(&s_slotCursor, static_cast<uint32_t>(pageCount), __ATOMIC_ACQ_REL)) & 0xFFu;
        if (baseSlot + pageCount > 256u) baseSlot = 0u;
        constexpr uint64_t kWindowBase = 0xFFFFFA00'20000000ULL; // PML4[500], PDPT[0], PD[256]
        uint64_t vaBase = kWindowBase + (static_cast<uint64_t>(baseSlot) << PAGE_SHIFT_4KB);

        uint64_t cacheBits = (cacheType == MMIO_CACHE_WC) ? PTE_PAT_4KB
                           : (cacheType == MMIO_CACHE_WB) ? 0ULL
                                                          : (PTE_PCD | PTE_PWT);

        auto toPhys = [](const void* p) noexcept -> uint64_t {
            uint64_t a = reinterpret_cast<uint64_t>(p);
            if (a >= 0xFFFFF80000000000ULL) return a - 0xFFFFF80000000000ULL;
            return a;
        };

        uint64_t savedCr0 = 0;
        __asm__ __volatile__("mov %%cr0, %0" : "=r"(savedCr0));
        if (savedCr0 & (1ULL << 16)) {
            uint64_t wpOff = savedCr0 & ~(1ULL << 16);
            __asm__ __volatile__("mov %0, %%cr0" : : "r"(wpOff) : "memory");
        }
        struct Cr0WpRestore {
            uint64_t orig;
            ~Cr0WpRestore() noexcept {
                if (orig & (1ULL << 16)) {
                    __asm__ __volatile__("mov %0, %%cr0" : : "r"(orig) : "memory");
                }
            }
        } wpRestore{savedCr0};

        auto* pml4 = reinterpret_cast<uint64_t*>(cr3Phys);
        constexpr uint64_t pml4Idx = (kWindowBase >> 39) & 0x1FFULL; // 500
        constexpr uint64_t pdptIdx = (kWindowBase >> 30) & 0x1FFULL; // 0
        constexpr uint64_t pdIdx   = (kWindowBase >> 21) & 0x1FFULL; // 256

        if (!(pml4[pml4Idx] & PTE_PRESENT)) {
            pml4[pml4Idx] = toPhys(s_staticPdpt) | PTE_PRESENT | PTE_WRITABLE;
        }
        auto* pdpt = reinterpret_cast<uint64_t*>(pml4[pml4Idx] & PTE_PHYS_MASK);
        if (!(pdpt[pdptIdx] & PTE_PRESENT)) {
            pdpt[pdptIdx] = toPhys(s_staticPd) | PTE_PRESENT | PTE_WRITABLE;
        }
        auto* pd = reinterpret_cast<uint64_t*>(pdpt[pdptIdx] & PTE_PHYS_MASK);
        if (!(pd[pdIdx] & PTE_PRESENT)) {
            pd[pdIdx] = toPhys(s_staticPt) | PTE_PRESENT | PTE_WRITABLE;
        }
        auto* pt = reinterpret_cast<uint64_t*>(pd[pdIdx] & PTE_PHYS_MASK);

        uint64_t firstPte = 0ULL;
        for (size_t i = 0; i < pageCount; ++i) {
            uint64_t va  = vaBase + (static_cast<uint64_t>(i) << PAGE_SHIFT_4KB);
            uint64_t pa  = physPage + (static_cast<uint64_t>(i) << PAGE_SHIFT_4KB);
            uint64_t pte = pa | PTE_PRESENT | PTE_WRITABLE | cacheBits | PTE_NO_EXECUTE;
            pt[(va >> 12) & 0x1FFULL] = pte;
            if (i == 0u) firstPte = pte;
            __asm__ __volatile__("invlpg (%0)" : : "r"(va) : "memory");
        }
        if (outFirstPte) *outFirstPte = firstPte;
        return vaBase + pageOff;
#else
        if (outFirstPte) *outFirstPte = 0ULL;
        (void)sizeBytes; (void)cacheType;
        return physAddr;
#endif
    }

    static uint64_t mapKernelMmio(uint64_t physAddr, size_t sizeBytes) noexcept {
        return mapKernelMmioEx(physAddr, sizeBytes, MMIO_CACHE_UC);
    }

    /**
     * @brief Unmap a Supervisor MMIO range previously mapped by mapKernelMmio (MmUnmapIoSpace).
     *        Clears leaf PTEs and flushes TLB without touching hardware MMIO physical addresses.
     */
    static void unmapKernelMmio(uint64_t vaAddr, size_t sizeBytes) noexcept {
        if (vaAddr < 0xFFFFFA00'00000000ULL || vaAddr >= 0xFFFFFA80'00000000ULL || sizeBytes == 0) return;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint64_t cr3 = 0;
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
        uint64_t cr3Phys = cr3 & PTE_PHYS_MASK;
        if (cr3Phys == 0) return;

        uint64_t savedCr0 = 0;
        __asm__ __volatile__("mov %%cr0, %0" : "=r"(savedCr0));
        if (savedCr0 & (1ULL << 16)) {
            uint64_t wpOff = savedCr0 & ~(1ULL << 16);
            __asm__ __volatile__("mov %0, %%cr0" : : "r"(wpOff) : "memory");
        }
        struct Cr0WpRestore {
            uint64_t orig;
            ~Cr0WpRestore() noexcept {
                if (orig & (1ULL << 16)) {
                    __asm__ __volatile__("mov %0, %%cr0" : : "r"(orig) : "memory");
                }
            }
        } wpRestore{savedCr0};

        uint64_t startPage = vaAddr & ~PAGE_MASK_4KB;
        uint64_t endPage   = (vaAddr + sizeBytes + PAGE_MASK_4KB) & ~PAGE_MASK_4KB;
        auto* pml4 = reinterpret_cast<uint64_t*>(cr3Phys);
        for (uint64_t va = startPage; va < endPage; va += PAGE_SIZE_4KB) {
            uint64_t pml4Idx = (va >> 39) & 0x1FF;
            uint64_t pdptIdx = (va >> 30) & 0x1FF;
            uint64_t pdIdx   = (va >> 21) & 0x1FF;
            uint64_t ptIdx   = (va >> 12) & 0x1FF;
            if (!(pml4[pml4Idx] & PTE_PRESENT)) continue;
            auto* pdpt = reinterpret_cast<uint64_t*>(pml4[pml4Idx] & PTE_PHYS_MASK);
            if (!(pdpt[pdptIdx] & PTE_PRESENT) || (pdpt[pdptIdx] & PTE_LARGE_PAGE)) continue;
            auto* pd = reinterpret_cast<uint64_t*>(pdpt[pdptIdx] & PTE_PHYS_MASK);
            if (!(pd[pdIdx] & PTE_PRESENT) || (pd[pdIdx] & PTE_LARGE_PAGE)) continue;
            auto* pt = reinterpret_cast<uint64_t*>(pd[pdIdx] & PTE_PHYS_MASK);
            pt[ptIdx] = 0ULL;
            __asm__ __volatile__("invlpg (%0)" : : "r"(va) : "memory");
        }
#else
        (void)vaAddr; (void)sizeBytes;
#endif
    }

    // Milestone 52: Per-Driver Ring-0 KASLR inside PML4[501] (256 x 128 KiB = 32 MiB)
    // Backed by dedicated static page tables (zero dynamic PT PFN leaks on reload!).
    static inline constexpr uint64_t SYS_KASLR_BASE_VA   = 0xFFFFFA80'00000000ULL;
    static inline constexpr uint64_t SYS_KASLR_SLOT_SIZE = 0x20000ULL; // 128 KiB per slot
    static inline constexpr size_t   SYS_KASLR_NUM_SLOTS = 256u;       // 32 MiB aperture
    static inline constexpr size_t   SYS_KASLR_NUM_PTS   = 16u;        // 16 x 2 MiB = 32 MiB

    alignas(4096) static inline uint64_t s_sysKaslrPdpt[512]{};
    alignas(4096) static inline uint64_t s_sysKaslrPd[512]{};
    alignas(4096) static inline uint64_t s_sysKaslrPts[SYS_KASLR_NUM_PTS][512]{};
    static inline bool     s_sysKaslrPtsReady{false};
    static inline uint64_t s_sysSlotBitmap[4]{}; // 256-bit occupancy bitmap
    static inline uint32_t s_driverKaslrActive{0};
    static inline uint32_t s_driverKaslrSlotsAllocated{0};
    static inline uint64_t s_driverKaslrBase0{0};
    static inline uint64_t s_driverKaslrBase1{0};

    [[nodiscard]] static uint32_t isDriverKaslrActive() noexcept { return s_driverKaslrActive; }
    [[nodiscard]] static uint32_t getDriverKaslrSlotsAllocated() noexcept { return s_driverKaslrSlotsAllocated; }
    [[nodiscard]] static uint64_t getDriverKaslrBase0() noexcept { return s_driverKaslrBase0; }
    [[nodiscard]] static uint64_t getDriverKaslrBase1() noexcept { return s_driverKaslrBase1; }

    static bool isSysSlotRangeFree(size_t startSlot, size_t count) noexcept {
        if (startSlot + count > SYS_KASLR_NUM_SLOTS) return false;
        for (size_t i = 0; i < count; ++i) {
            size_t s = startSlot + i;
            if ((s_sysSlotBitmap[s >> 6] & (1ULL << (s & 63u))) != 0ULL) return false;
        }
        return true;
    }

    static void setSysSlotRange(size_t startSlot, size_t count, bool used) noexcept {
        for (size_t i = 0; i < count && (startSlot + i) < SYS_KASLR_NUM_SLOTS; ++i) {
            size_t s = startSlot + i;
            uint64_t bit = 1ULL << (s & 63u);
            if (used) s_sysSlotBitmap[s >> 6] |= bit;
            else      s_sysSlotBitmap[s >> 6] &= ~bit;
        }
    }

    /**
     * @brief Allocate a Ring-0 kernel driver image region in PML4[501] with optional
     *        cryptographic Per-Driver KASLR (when entropy64 != 0).
     *        Automatically inherited across every isolated per-process CR3 and SMEP-safe.
     */
    static uint64_t allocKernelModuleRegion(size_t sizeBytes, uint64_t entropy64 = 0) noexcept {
        if (sizeBytes == 0) return 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint64_t cr3 = 0;
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
        uint64_t cr3Phys = cr3 & PTE_PHYS_MASK;
        if (cr3Phys == 0) return 0;

        size_t alignedLen = (sizeBytes + PAGE_MASK_4KB) & ~PAGE_MASK_4KB;
        size_t slotsNeeded = (alignedLen + SYS_KASLR_SLOT_SIZE - 1ULL) / SYS_KASLR_SLOT_SIZE;
        if (slotsNeeded == 0) slotsNeeded = 1;

        size_t chosenSlot = SYS_KASLR_NUM_SLOTS;
        if (entropy64 != 0ULL && slotsNeeded < SYS_KASLR_NUM_SLOTS) {
            // Mix entropy and avoid slot 0 so randomized Ring-0 bases never start at 0xFFFFFA80'00000000
            uint64_t mix = entropy64 ^ (entropy64 >> 17) ^ (entropy64 * 0x9E3779B97F4A7C15ULL);
            size_t span = SYS_KASLR_NUM_SLOTS - slotsNeeded; // >= 1
            size_t startSlot = 1u + static_cast<size_t>(mix % span);
            for (size_t probe = 0; probe < SYS_KASLR_NUM_SLOTS; ++probe) {
                size_t cand = 1u + ((startSlot - 1u + probe) % span);
                if (isSysSlotRangeFree(cand, slotsNeeded)) {
                    chosenSlot = cand;
                    break;
                }
            }
            if (chosenSlot < SYS_KASLR_NUM_SLOTS) {
                s_driverKaslrActive = 1u;
            }
        }
        if (chosenSlot >= SYS_KASLR_NUM_SLOTS) {
            for (size_t cand = 0; cand + slotsNeeded <= SYS_KASLR_NUM_SLOTS; ++cand) {
                if (isSysSlotRangeFree(cand, slotsNeeded)) {
                    chosenSlot = cand;
                    break;
                }
            }
        }
        if (chosenSlot >= SYS_KASLR_NUM_SLOTS) return 0;

        setSysSlotRange(chosenSlot, slotsNeeded, true);
        uint64_t vaBase = SYS_KASLR_BASE_VA + static_cast<uint64_t>(chosenSlot) * SYS_KASLR_SLOT_SIZE;

        uint64_t savedCr0 = 0;
        __asm__ __volatile__("mov %%cr0, %0" : "=r"(savedCr0));
        if (savedCr0 & (1ULL << 16)) {
            uint64_t wpOff = savedCr0 & ~(1ULL << 16);
            __asm__ __volatile__("mov %0, %%cr0" : : "r"(wpOff) : "memory");
        }
        struct Cr0WpRestore {
            uint64_t orig;
            ~Cr0WpRestore() noexcept {
                if (orig & (1ULL << 16)) {
                    __asm__ __volatile__("mov %0, %%cr0" : : "r"(orig) : "memory");
                }
            }
        } wpRestore{savedCr0};

        auto* pml4 = reinterpret_cast<uint64_t*>(cr3Phys);
        constexpr uint64_t kSysPml4Idx = (SYS_KASLR_BASE_VA >> 39) & 0x1FFULL; // 501
        if (!s_sysKaslrPtsReady) {
            uint64_t pdptPhys = getPhysicalAddress(cr3Phys, reinterpret_cast<uint64_t>(s_sysKaslrPdpt));
            uint64_t pdPhys   = getPhysicalAddress(cr3Phys, reinterpret_cast<uint64_t>(s_sysKaslrPd));
            if (pdptPhys != 0 && pdPhys != 0) {
                for (size_t i = 0; i < 512; ++i) { s_sysKaslrPdpt[i] = 0; s_sysKaslrPd[i] = 0; }
                for (size_t p = 0; p < SYS_KASLR_NUM_PTS; ++p) {
                    for (size_t i = 0; i < 512; ++i) s_sysKaslrPts[p][i] = 0;
                    uint64_t ptPhys = getPhysicalAddress(cr3Phys, reinterpret_cast<uint64_t>(s_sysKaslrPts[p]));
                    if (ptPhys != 0) {
                        s_sysKaslrPd[p] = (ptPhys & PTE_PHYS_MASK) | PTE_PRESENT | PTE_WRITABLE;
                    }
                }
                s_sysKaslrPdpt[0] = (pdPhys & PTE_PHYS_MASK) | PTE_PRESENT | PTE_WRITABLE;
                pml4[kSysPml4Idx] = (pdptPhys & PTE_PHYS_MASK) | PTE_PRESENT | PTE_WRITABLE;
                s_sysKaslrPtsReady = true;
            }
        } else if (!(pml4[kSysPml4Idx] & PTE_PRESENT)) {
            uint64_t pdptPhys = getPhysicalAddress(cr3Phys, reinterpret_cast<uint64_t>(s_sysKaslrPdpt));
            if (pdptPhys != 0) {
                pml4[kSysPml4Idx] = (pdptPhys & PTE_PHYS_MASK) | PTE_PRESENT | PTE_WRITABLE;
            }
        }

        for (size_t off = 0; off < alignedLen; off += PAGE_SIZE_4KB) {
            uint64_t phys = BareMetalPfnAllocator::get().allocatePage();
            if (!phys) {
                setSysSlotRange(chosenSlot, slotsNeeded, false);
                return 0;
            }
            uint64_t va = vaBase + off;
            uint64_t pml4Idx = (va >> 39) & 0x1FF;
            uint64_t pdptIdx = (va >> 30) & 0x1FF;
            uint64_t pdIdx   = (va >> 21) & 0x1FF;
            uint64_t ptIdx   = (va >> 12) & 0x1FF;

            if (!(pml4[pml4Idx] & PTE_PRESENT)) {
                uint64_t newPdpt = BareMetalPfnAllocator::get().allocatePage();
                if (!newPdpt) return 0;
                pml4[pml4Idx] = newPdpt | PTE_PRESENT | PTE_WRITABLE; // Ring-0 only
            }
            auto* pdpt = reinterpret_cast<uint64_t*>(pml4[pml4Idx] & PTE_PHYS_MASK);
            if (!(pdpt[pdptIdx] & PTE_PRESENT)) {
                uint64_t newPd = BareMetalPfnAllocator::get().allocatePage();
                if (!newPd) return 0;
                pdpt[pdptIdx] = newPd | PTE_PRESENT | PTE_WRITABLE;
            }
            auto* pd = reinterpret_cast<uint64_t*>(pdpt[pdptIdx] & PTE_PHYS_MASK);
            if (!(pd[pdIdx] & PTE_PRESENT)) {
                uint64_t newPt = BareMetalPfnAllocator::get().allocatePage();
                if (!newPt) return 0;
                pd[pdIdx] = newPt | PTE_PRESENT | PTE_WRITABLE;
            }
            auto* pt = reinterpret_cast<uint64_t*>(pd[pdIdx] & PTE_PHYS_MASK);
            pt[ptIdx] = phys | PTE_PRESENT | PTE_WRITABLE; // Writable during PE load; locked W^X after IAT bind
            __asm__ __volatile__("invlpg (%0)" : : "r"(va) : "memory");
        }
        __asm__ __volatile__("mov %0, %%cr3" : : "r"(cr3) : "memory");

        s_driverKaslrSlotsAllocated++;
        if (s_driverKaslrBase0 == 0ULL)      s_driverKaslrBase0 = vaBase;
        else if (s_driverKaslrBase1 == 0ULL) s_driverKaslrBase1 = vaBase;
        return vaBase;
#else
        (void)sizeBytes;
        (void)entropy64;
        return 0;
#endif
    }

    /**
     * @brief Unmap a canonical high-half Ring-0 kernel driver image (PML4[501]),
     *        release its KASLR slot(s), and return every backing physical 4 KiB PFN.
     */
    static size_t freeKernelModuleRegion(uint64_t vaBase, size_t sizeBytes) noexcept {
        if (vaBase == 0 || sizeBytes == 0) return 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint64_t cr3 = 0;
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
        uint64_t cr3Phys = cr3 & PTE_PHYS_MASK;
        if (cr3Phys == 0) return 0;

        uint64_t startVa = vaBase & ~PAGE_MASK_4KB;
        size_t alignedLen = (sizeBytes + PAGE_MASK_4KB) & ~PAGE_MASK_4KB;

        uint64_t savedCr0 = 0;
        __asm__ __volatile__("mov %%cr0, %0" : "=r"(savedCr0));
        if (savedCr0 & (1ULL << 16)) {
            uint64_t wpOff = savedCr0 & ~(1ULL << 16);
            __asm__ __volatile__("mov %0, %%cr0" : : "r"(wpOff) : "memory");
        }
        struct Cr0WpRestore {
            uint64_t orig;
            ~Cr0WpRestore() noexcept {
                if (orig & (1ULL << 16)) {
                    __asm__ __volatile__("mov %0, %%cr0" : : "r"(orig) : "memory");
                }
            }
        } wpRestore{savedCr0};

        auto& pfn = BareMetalPfnAllocator::get();
        auto* pml4 = reinterpret_cast<uint64_t*>(cr3Phys);
        size_t freed = 0;
        for (size_t off = 0; off < alignedLen; off += PAGE_SIZE_4KB) {
            uint64_t va = startVa + off;
            uint64_t pml4Idx = (va >> 39) & 0x1FF;
            uint64_t pdptIdx = (va >> 30) & 0x1FF;
            uint64_t pdIdx   = (va >> 21) & 0x1FF;
            uint64_t ptIdx   = (va >> 12) & 0x1FF;

            if (!(pml4[pml4Idx] & PTE_PRESENT)) continue;
            auto* pdpt = reinterpret_cast<uint64_t*>(pml4[pml4Idx] & PTE_PHYS_MASK);
            if (!(pdpt[pdptIdx] & PTE_PRESENT) || (pdpt[pdptIdx] & PTE_LARGE_PAGE)) continue;
            auto* pd = reinterpret_cast<uint64_t*>(pdpt[pdptIdx] & PTE_PHYS_MASK);
            if (!(pd[pdIdx] & PTE_PRESENT) || (pd[pdIdx] & PTE_LARGE_PAGE)) continue;
            auto* pt = reinterpret_cast<uint64_t*>(pd[pdIdx] & PTE_PHYS_MASK);
            if (!(pt[ptIdx] & PTE_PRESENT)) continue;

            uint64_t leafPhys = pt[ptIdx] & PTE_PHYS_MASK;
            pt[ptIdx] = 0;
            if (leafPhys >= PFN_POOL_PHYS_BASE) {
                pfn.freePage(leafPhys);
                freed++;
            }
            __asm__ __volatile__("invlpg (%0)" : : "r"(va) : "memory");
        }
        __asm__ __volatile__("mov %0, %%cr3" : : "r"(cr3) : "memory");

        // Reclaim KASLR slot bit(s) so driver unload/reload never leaks VA slots
        if (startVa >= SYS_KASLR_BASE_VA &&
            startVa < (SYS_KASLR_BASE_VA + SYS_KASLR_NUM_SLOTS * SYS_KASLR_SLOT_SIZE)) {
            size_t slot = static_cast<size_t>((startVa - SYS_KASLR_BASE_VA) / SYS_KASLR_SLOT_SIZE);
            size_t slotsUsed = (alignedLen + SYS_KASLR_SLOT_SIZE - 1ULL) / SYS_KASLR_SLOT_SIZE;
            if (slotsUsed == 0) slotsUsed = 1;
            setSysSlotRange(slot, slotsUsed, false);
        }
        return freed;
#else
        (void)vaBase;
        (void)sizeBytes;
        return 0;
#endif
    }

    static inline uint32_t s_wxProtectedPages{0};

    [[nodiscard]] static uint32_t getWxProtectedPages() noexcept {
        return s_wxProtectedPages;
    }

    /**
     * @brief Enforce hardware W^X page permissions (R-X / R-- / RW-, U/S, NX) across
     *        an already-mapped 4 KiB page range in cr3Phys.
     */
    static uint32_t protectPageRange(
        uint64_t cr3Phys,
        uint64_t vaStart,
        size_t sizeBytes,
        uint64_t leafFlags
    ) noexcept {
        if (cr3Phys == 0 || sizeBytes == 0) return 0;
        uint64_t alignedStart = vaStart & ~PAGE_MASK_4KB;
        uint64_t alignedEnd   = (vaStart + sizeBytes + PAGE_MASK_4KB) & ~PAGE_MASK_4KB;
        uint32_t updated = 0;

        uint64_t savedCr0 = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %%cr0, %0" : "=r"(savedCr0));
        if (savedCr0 & (1ULL << 16)) {
            uint64_t wpOff = savedCr0 & ~(1ULL << 16);
            __asm__ __volatile__("mov %0, %%cr0" : : "r"(wpOff) : "memory");
        }
#endif
        struct Cr0WpRestore {
            uint64_t orig;
            ~Cr0WpRestore() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
                if (orig & (1ULL << 16)) {
                    __asm__ __volatile__("mov %0, %%cr0" : : "r"(orig) : "memory");
                }
#else
                (void)orig;
#endif
            }
        } wpRestore{savedCr0};

        auto* pml4 = reinterpret_cast<uint64_t*>(cr3Phys & PTE_PHYS_MASK);
        for (uint64_t va = alignedStart; va < alignedEnd; va += PAGE_SIZE_4KB) {
            uint64_t pml4Idx = (va >> 39) & 0x1FF;
            uint64_t pdptIdx = (va >> 30) & 0x1FF;
            uint64_t pdIdx   = (va >> 21) & 0x1FF;
            uint64_t ptIdx   = (va >> 12) & 0x1FF;

            if (!(pml4[pml4Idx] & PTE_PRESENT)) continue;
            auto* pdpt = reinterpret_cast<uint64_t*>(pml4[pml4Idx] & PTE_PHYS_MASK);
            if (!(pdpt[pdptIdx] & PTE_PRESENT) || (pdpt[pdptIdx] & PTE_LARGE_PAGE)) continue;
            auto* pd = reinterpret_cast<uint64_t*>(pdpt[pdptIdx] & PTE_PHYS_MASK);
            if (!(pd[pdIdx] & PTE_PRESENT) || (pd[pdIdx] & PTE_LARGE_PAGE)) continue;
            auto* pt = reinterpret_cast<uint64_t*>(pd[pdIdx] & PTE_PHYS_MASK);
            uint64_t curEntry = pt[ptIdx];
            if (curEntry == 0) continue;

            uint64_t phys = curEntry & PTE_PHYS_MASK;
            uint64_t preserved = curEntry & (PTE_SHARED_SECTION | PTE_PINNED);
            bool isDemandZero = ((curEntry & PTE_DEMAND_ZERO) != 0 && (curEntry & PTE_PRESENT) == 0);
            bool isTransition = ((curEntry & PTE_TRANSITION) != 0 && (curEntry & PTE_PRESENT) == 0);
            if (isDemandZero) {
                // Keep lazy demand-zero page uncommitted while updating its target protection & guard bits
                uint64_t newEntry = (leafFlags & ~PTE_PRESENT) | PTE_DEMAND_ZERO | (preserved & PTE_SHARED_SECTION);
                pt[ptIdx] = newEntry;
            } else if (isTransition) {
                // Keep HMB 2.0 Transition slot intact while updating preserved per-page protection bits
                uint64_t protMask = leafFlags & (PTE_WRITABLE | PTE_USER | PTE_NO_EXECUTE | PTE_COW);
                pt[ptIdx] = (curEntry & PTE_SLOT_MASK) | PTE_TRANSITION | protMask;
            } else if ((curEntry & PTE_PRESENT) != 0 || (curEntry & PTE_GUARD) != 0) {
                // Apply leafFlags cleanly: if PTE_GUARD requested, leafFlags has PTE_PRESENT=0 & PTE_GUARD=1
                uint64_t effectiveFlags = (leafFlags & PTE_GUARD) ? (leafFlags & ~PTE_PRESENT) : (leafFlags | PTE_PRESENT);
                pt[ptIdx] = phys | effectiveFlags | preserved;
            } else {
                continue;
            }
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            __asm__ __volatile__("invlpg (%0)" : : "r"(va) : "memory");
#endif
            updated++;
        }
        s_wxProtectedPages += updated;
        return updated;
    }

    /**
     * @brief Translate Win32 PAGE_* protection flags (incl. PAGE_WRITECOPY & PAGE_GUARD) to
     *        hardware x86-64 user leaf PTE flags.
     */
    [[nodiscard]] static uint64_t win32ProtectToUserPteFlags(uint32_t protect) noexcept {
        uint32_t baseProt = protect & 0xFFu;
        bool isGuard = (protect & PAGE_GUARD) != 0;
        bool isNoAccess = (baseProt == PAGE_NOACCESS);
        bool isCow = (baseProt == PAGE_WRITECOPY || baseProt == PAGE_EXECUTE_WRITECOPY);
        uint64_t flags = isGuard ? PTE_GUARD : PTE_PRESENT;
        if (!isNoAccess) {
            flags |= PTE_USER;
        }
        if (isCow) {
            // CoW maps read-only (PTE_WRITABLE=0) with PTE_COW=1 so the first write traps #PF and splits!
            flags |= PTE_COW;
        } else if (baseProt == PAGE_READWRITE || baseProt == PAGE_EXECUTE_READWRITE) {
            flags |= PTE_WRITABLE;
        }
        bool isExec = (baseProt == PAGE_EXECUTE || baseProt == PAGE_EXECUTE_READ ||
                       baseProt == PAGE_EXECUTE_READWRITE || baseProt == PAGE_EXECUTE_WRITECOPY);
        if (!isExec) {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            uint32_t eferLo = 0, eferHi = 0;
            __asm__ __volatile__("rdmsr" : "=a"(eferLo), "=d"(eferHi) : "c"(0xC0000080));
            if (eferLo & (1u << 11)) {
                flags |= PTE_NO_EXECUTE;
            }
#else
            flags |= PTE_NO_EXECUTE;
#endif
        }
        return flags;
    }

    /**
     * @brief Decode live hardware x86-64 user leaf PTE bits back to canonical Win32 PAGE_*.
     */
    [[nodiscard]] static uint32_t userPteFlagsToWin32Protect(uint64_t pte, uint32_t fallbackProtect) noexcept {
        if (pte == 0) return 0; // Uncommitted MEM_RESERVE page
        bool isGuard      = (pte & PTE_GUARD) != 0;
        bool isDemandZero = (pte & PTE_DEMAND_ZERO) != 0;
        bool isTransition = (pte & PTE_TRANSITION) != 0;
        if ((pte & PTE_PRESENT) == 0 && !isGuard && !isDemandZero && !isTransition) return PAGE_NOACCESS;
        if ((pte & PTE_USER) == 0) return PAGE_NOACCESS;
        bool isCow    = (pte & PTE_COW) != 0;
        bool writable = (pte & PTE_WRITABLE) != 0;
        bool nx       = (pte & PTE_NO_EXECUTE) != 0;
        uint32_t baseProt = PAGE_READONLY;
        if (isCow) {
            baseProt = (!nx && ((fallbackProtect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0))
                ? PAGE_EXECUTE_WRITECOPY : PAGE_WRITECOPY;
        } else if (!nx && ((fallbackProtect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE)) != 0)) {
            baseProt = writable ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ;
        } else {
            baseProt = writable ? PAGE_READWRITE : PAGE_READONLY;
        }
        return isGuard ? (baseProt | PAGE_GUARD) : baseProt;
    }

    /**
     * @brief Pin or unpin committed pages in cr3Phys (VirtualLock / VirtualUnlock / MmProbeAndLockPages).
     *        If a target page is currently swapped out in HMB (PTE_TRANSITION), faults it back in first!
     */
    static uint32_t lockPageRange(uint64_t cr3Phys, uint64_t vaStart, size_t sizeBytes, bool doLock) noexcept {
        if (cr3Phys == 0 || sizeBytes == 0) return 0;
        uint64_t alignedStart = vaStart & ~PAGE_MASK_4KB;
        uint64_t alignedEnd   = (vaStart + sizeBytes + PAGE_MASK_4KB) & ~PAGE_MASK_4KB;
        uint32_t affected = 0;

        uint64_t savedCr0 = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %%cr0, %0" : "=r"(savedCr0));
        if (savedCr0 & (1ULL << 16)) {
            uint64_t wpOff = savedCr0 & ~(1ULL << 16);
            __asm__ __volatile__("mov %0, %%cr0" : : "r"(wpOff) : "memory");
        }
#endif
        struct Cr0WpRestore {
            uint64_t orig;
            ~Cr0WpRestore() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
                if (orig & (1ULL << 16)) {
                    __asm__ __volatile__("mov %0, %%cr0" : : "r"(orig) : "memory");
                }
#else
                (void)orig;
#endif
            }
        } wpRestore{savedCr0};

        auto& pfn = BareMetalPfnAllocator::get();
        auto* pml4 = reinterpret_cast<uint64_t*>(cr3Phys & PTE_PHYS_MASK);
        for (uint64_t va = alignedStart; va < alignedEnd; va += PAGE_SIZE_4KB) {
            uint64_t pml4Idx = (va >> 39) & 0x1FF;
            uint64_t pdptIdx = (va >> 30) & 0x1FF;
            uint64_t pdIdx   = (va >> 21) & 0x1FF;
            uint64_t ptIdx   = (va >> 12) & 0x1FF;

            if (!(pml4[pml4Idx] & PTE_PRESENT)) continue;
            auto* pdpt = reinterpret_cast<uint64_t*>(pml4[pml4Idx] & PTE_PHYS_MASK);
            if (!(pdpt[pdptIdx] & PTE_PRESENT) || (pdpt[pdptIdx] & PTE_LARGE_PAGE)) continue;
            auto* pd = reinterpret_cast<uint64_t*>(pdpt[pdptIdx] & PTE_PHYS_MASK);
            if (!(pd[pdIdx] & PTE_PRESENT) || (pd[pdIdx] & PTE_LARGE_PAGE)) continue;
            auto* pt = reinterpret_cast<uint64_t*>(pd[pdIdx] & PTE_PHYS_MASK);
            uint64_t cur = pt[ptIdx];

            // If locking a page currently swapped in HMB, fault it back into RAM first!
            if (doLock && (cur & PTE_PRESENT) == 0 && (cur & PTE_TRANSITION) != 0) {
                uint32_t slotId = static_cast<uint32_t>((cur & PTE_SLOT_MASK) >> PTE_SLOT_SHIFT);
                uint64_t phys = pfn.allocatePage();
                if (!phys) break;
                if (!hmb_pagefile::HmbPagefileManager::get().readPage(slotId, reinterpret_cast<void*>(phys))) {
                    std::memset(reinterpret_cast<void*>(phys), 0, PAGE_SIZE_4KB);
                }
                hmb_pagefile::HmbPagefileManager::get().freeSlot(slotId);
                uint64_t prot = cur & (PTE_WRITABLE | PTE_USER | PTE_NO_EXECUTE | PTE_COW);
                if (prot == 0) prot = PTE_USER | PTE_WRITABLE | PTE_NO_EXECUTE;
                cur = (phys & PTE_PHYS_MASK) | prot | PTE_PRESENT;
                pt[ptIdx] = cur;
            }
            if ((cur & PTE_PRESENT) == 0) continue;

            uint64_t phys = cur & PTE_PHYS_MASK;
            if (doLock) {
                if ((cur & PTE_PINNED) == 0) {
                    pt[ptIdx] = cur | PTE_PINNED;
                    pfn.lockPage(phys);
                    affected++;
                }
            } else {
                if ((cur & PTE_PINNED) != 0) {
                    pt[ptIdx] = cur & ~PTE_PINNED;
                    pfn.unlockPage(phys);
                    affected++;
                }
            }
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            __asm__ __volatile__("invlpg (%0)" : : "r"(va) : "memory");
#endif
        }
        return affected;
    }
};

// ============================================================================
// 3. Virtual Address Descriptors (VAD) & User Address Space Manager
// ============================================================================

struct BareMetalVad {
    uint64_t startVa{0};
    uint64_t endVa{0};
    uint32_t allocationType{0}; // MEM_COMMIT or MEM_RESERVE
    uint32_t protection{0};     // Current PAGE_READWRITE, PAGE_READONLY, PAGE_EXECUTE_READ, etc.
    uint32_t initialProtect{0}; // Initial AllocationProtect for MEMORY_BASIC_INFORMATION
    bool     isStack{false};
    bool     isSectionView{false};
    bool     isDynamicPrivate{false}; // True ONLY for VirtualAlloc private heap VADs (eligible for HMB WS trim!)
    bool     isLargePage{false};      // True for hardware 2 MiB Large Page VADs (PDE.PS == 1)
    bool     isHugePage1Gb{false};    // True for hardware 1 GiB Huge Page VADs (PDPTE.PS == 1)
    uint32_t numaNode{0};             // ACPI SRAT NUMA node backing this VAD
    bool     inUse{false};
    bool     isPlaceholder{false};    // True for MEM_RESERVE_PLACEHOLDER VADs (VirtualAlloc2 / MapViewOfFile3)
    bool     isOffered{false};        // True when pages were offered via OfferVirtualMemory
    bool     isWriteWatch{false};     // Milestone 138: True for MEM_WRITE_WATCH VADs (GetWriteWatch / ResetWriteWatch)
    bool     isPhysicalAwe{false};    // Milestone 138: True for MEM_PHYSICAL AWE VADs (MapUserPhysicalPages)
};

class BareMetalVadTable {
public:
    static constexpr size_t BASE_VADS         = 64;
    static constexpr size_t MAX_EXT_VAD_PAGES = 8;
    static constexpr size_t EXT_VADS_PER_PAGE = 64; // 64 * 48 B = 3,072 B <= 4,096 B (1 PFN frame)
    static constexpr size_t MAX_VADS          = BASE_VADS + (MAX_EXT_VAD_PAGES * EXT_VADS_PER_PAGE); // 576 VADs/proc!

    static_assert(EXT_VADS_PER_PAGE * sizeof(BareMetalVad) <= PAGE_SIZE_4KB,
                  "BareMetalVad overflow slab must fit inside a single 4 KiB PFN");

private:
    static inline BareMetalVadTable* s_activeTableOverride{nullptr};
    static inline uint32_t s_extPagesActive{0};
    static inline uint32_t s_extPagesPeak{0};
    static inline uint32_t s_extPagesAllocTotal{0};
    static inline uint32_t s_extPagesFreedTotal{0};

    BareMetalVad m_vads[BASE_VADS]{};
    uint64_t     m_extPagesPhys[MAX_EXT_VAD_PAGES]{};
    uint16_t     m_extPageActive[MAX_EXT_VAD_PAGES]{};
    mutable volatile uint32_t m_vadLock{0};
    uint64_t     m_nextDynamicVa{0x00000000'20000000ULL}; // User dynamic allocation base: 512 MB
    uint64_t     m_heapPoolBase{0};
    size_t       m_heapPoolSize{0};
    size_t       m_heapPoolOffset{0};

    uint64_t lockVadIrqSave() const noexcept {
        uint64_t flags = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
#endif
        while (__atomic_exchange_n(&m_vadLock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        return flags;
    }

    void unlockVadIrqRestore(uint64_t flags) const noexcept {
        __atomic_store_n(&m_vadLock, 0u, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (flags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#else
        (void)flags;
#endif
    }

    BareMetalVad* vadPtrUnlocked(size_t idx) noexcept {
        if (idx < BASE_VADS) return &m_vads[idx];
        size_t rel = idx - BASE_VADS;
        size_t p   = rel >> 6;
        size_t s   = rel & 63u;
        if (p >= MAX_EXT_VAD_PAGES || m_extPagesPhys[p] == 0ULL) return nullptr;
        return &reinterpret_cast<BareMetalVad*>(m_extPagesPhys[p])[s];
    }

    const BareMetalVad* vadPtrUnlocked(size_t idx) const noexcept {
        if (idx < BASE_VADS) return &m_vads[idx];
        size_t rel = idx - BASE_VADS;
        size_t p   = rel >> 6;
        size_t s   = rel & 63u;
        if (p >= MAX_EXT_VAD_PAGES || m_extPagesPhys[p] == 0ULL) return nullptr;
        return &reinterpret_cast<const BareMetalVad*>(m_extPagesPhys[p])[s];
    }

    static void noteExtPageAllocated() noexcept {
        uint32_t cur = __atomic_add_fetch(&s_extPagesActive, 1u, __ATOMIC_ACQ_REL);
        __atomic_add_fetch(&s_extPagesAllocTotal, 1u, __ATOMIC_RELAXED);
        uint32_t pk = __atomic_load_n(&s_extPagesPeak, __ATOMIC_RELAXED);
        while (cur > pk && !__atomic_compare_exchange_n(&s_extPagesPeak, &pk, cur, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
    }

    static void noteExtPageFreed() noexcept {
        uint32_t cur = __atomic_load_n(&s_extPagesActive, __ATOMIC_ACQUIRE);
        while (cur > 0u && !__atomic_compare_exchange_n(&s_extPagesActive, &cur, cur - 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
        __atomic_add_fetch(&s_extPagesFreedTotal, 1u, __ATOMIC_RELAXED);
    }

    BareMetalVad* findFreeVadUnlocked(size_t& outIdx) noexcept {
        for (size_t i = 0; i < BASE_VADS; ++i) {
            if (!m_vads[i].inUse) { outIdx = i; return &m_vads[i]; }
        }
        for (size_t p = 0; p < MAX_EXT_VAD_PAGES; ++p) {
            if (m_extPagesPhys[p] == 0ULL) continue;
            auto* arr = reinterpret_cast<BareMetalVad*>(m_extPagesPhys[p]);
            for (size_t s = 0; s < EXT_VADS_PER_PAGE; ++s) {
                if (!arr[s].inUse) { outIdx = BASE_VADS + (p << 6) + s; return &arr[s]; }
            }
        }
        return nullptr;
    }

    // Reserve a VAD slot (setting inUse=true atomically under m_vadLock), growing a 4 KiB PFN
    // overflow slab outside m_vadLock if all inline + attached slabs are full!
    BareMetalVad* claimVadSlot(size_t& outIdx) noexcept {
        uint64_t fl = lockVadIrqSave();
        if (auto* v = findFreeVadUnlocked(outIdx)) {
            v->inUse = true;
            if (outIdx >= BASE_VADS) m_extPageActive[(outIdx - BASE_VADS) >> 6]++;
            unlockVadIrqRestore(fl);
            return v;
        }
        bool hasRoomForExt = false;
        for (size_t p = 0; p < MAX_EXT_VAD_PAGES; ++p) {
            if (m_extPagesPhys[p] == 0ULL) { hasRoomForExt = true; break; }
        }
        unlockVadIrqRestore(fl);
        if (!hasRoomForExt) return nullptr;

        // Allocate fresh zeroed 4 KiB PFN slab outside m_vadLock (strict acyclic lock order!)
        uint64_t newPage = BareMetalPfnAllocator::get().allocatePage();
        if (newPage == 0ULL) return nullptr;
        std::memset(reinterpret_cast<void*>(newPage), 0, PAGE_SIZE_4KB);

        fl = lockVadIrqSave();
        BareMetalVad* claimed = nullptr;
        bool attached = false;
        for (size_t p = 0; p < MAX_EXT_VAD_PAGES; ++p) {
            if (m_extPagesPhys[p] == 0ULL) {
                m_extPagesPhys[p]  = newPage;
                m_extPageActive[p] = 1u;
                noteExtPageAllocated();
                outIdx  = BASE_VADS + (p << 6);
                claimed = &reinterpret_cast<BareMetalVad*>(newPage)[0];
                claimed->inUse = true;
                attached = true;
                break;
            }
        }
        if (!attached) {
            // Another core raced to attach; retry existing slabs
            if (auto* v = findFreeVadUnlocked(outIdx)) {
                v->inUse = true;
                if (outIdx >= BASE_VADS) m_extPageActive[(outIdx - BASE_VADS) >> 6]++;
                claimed = v;
            }
        }
        unlockVadIrqRestore(fl);
        if (!attached) {
            BareMetalPfnAllocator::get().freePage(newPage);
        }
        return claimed;
    }

    void releaseVadSlotByIdx(size_t idx) noexcept {
        uint64_t pageToFree = 0ULL;
        uint64_t fl = lockVadIrqSave();
        if (auto* v = vadPtrUnlocked(idx)) {
            bool wasInUse = v->inUse;
            *v = BareMetalVad{};
            if (wasInUse && idx >= BASE_VADS) {
                size_t p = (idx - BASE_VADS) >> 6;
                if (p < MAX_EXT_VAD_PAGES && m_extPageActive[p] > 0u) {
                    m_extPageActive[p]--;
                    if (m_extPageActive[p] == 0u && m_extPagesPhys[p] != 0ULL) {
                        pageToFree = m_extPagesPhys[p];
                        m_extPagesPhys[p] = 0ULL;
                        noteExtPageFreed();
                    }
                }
            }
        }
        unlockVadIrqRestore(fl);
        if (pageToFree != 0ULL) {
            BareMetalPfnAllocator::get().freePage(pageToFree);
        }
    }

public:
    static BareMetalVadTable& get() noexcept {
        static BareMetalVadTable instance;
        return s_activeTableOverride ? *s_activeTableOverride : instance;
    }

    static void setActiveTable(BareMetalVadTable* tbl) noexcept {
        s_activeTableOverride = tbl;
    }

    [[nodiscard]] static uint32_t getExtPagesActive() noexcept     { return __atomic_load_n(&s_extPagesActive, __ATOMIC_ACQUIRE); }
    [[nodiscard]] static uint32_t getExtPagesPeak() noexcept       { return __atomic_load_n(&s_extPagesPeak, __ATOMIC_ACQUIRE); }
    [[nodiscard]] static uint32_t getExtPagesAllocTotal() noexcept { return __atomic_load_n(&s_extPagesAllocTotal, __ATOMIC_ACQUIRE); }
    [[nodiscard]] static uint32_t getExtPagesFreedTotal() noexcept { return __atomic_load_n(&s_extPagesFreedTotal, __ATOMIC_ACQUIRE); }

    void setNextDynamicVa(uint64_t va) noexcept {
        m_nextDynamicVa = va;
    }

    void releaseExtPages() noexcept {
        uint64_t toFree[MAX_EXT_VAD_PAGES]{};
        size_t nFree = 0u;
        uint64_t fl = lockVadIrqSave();
        for (size_t p = 0; p < MAX_EXT_VAD_PAGES; ++p) {
            if (m_extPagesPhys[p] != 0ULL) {
                toFree[nFree++] = m_extPagesPhys[p];
                m_extPagesPhys[p]  = 0ULL;
                m_extPageActive[p] = 0u;
                noteExtPageFreed();
            }
        }
        unlockVadIrqRestore(fl);
        for (size_t i = 0; i < nFree; ++i) {
            BareMetalPfnAllocator::get().freePage(toFree[i]);
        }
    }

    void initialize() noexcept {
        releaseExtPages();
        for (size_t i = 0; i < BASE_VADS; ++i) {
            m_vads[i] = BareMetalVad{};
        }
        m_nextDynamicVa = 0x00000000'20000000ULL;
        m_heapPoolBase = 0;
        m_heapPoolSize = 0;
        m_heapPoolOffset = 0;
    }

    void reset() noexcept {
        initialize();
    }

    void setHeapPool(uint64_t baseVa, size_t size) noexcept {
        m_heapPoolBase = baseVa;
        m_heapPoolSize = size;
        m_heapPoolOffset = 0;
    }

    /**
     * @brief Register a known region (e.g. user image, stack, PEB/TEB).
     */
    bool registerRegion(uint64_t startVa, size_t size, uint32_t allocType, uint32_t protect, bool isStack = false) noexcept {
        if (size == 0) return false;
        uint64_t endVa = (startVa + size + PAGE_MASK_4KB) & ~PAGE_MASK_4KB;
        startVa &= ~PAGE_MASK_4KB;

        size_t idx = 0u;
        BareMetalVad* vad = claimVadSlot(idx);
        if (!vad) return false;
        vad->startVa = startVa;
        vad->endVa = endVa;
        vad->allocationType = allocType;
        vad->protection = protect;
        vad->initialProtect = protect;
        vad->isStack = isStack;
        vad->isSectionView = false;
        vad->isDynamicPrivate = false;
        vad->isLargePage = false;
        vad->isHugePage1Gb = false;
        vad->numaNode = 0;
        return true;
    }

    /**
     * @brief Allocate/Reserve a new virtual memory region for userland (NtAllocateVirtualMemory).
     */
    NtStatus allocateVirtualMemory(
        uint64_t cr3Phys,
        uint64_t& baseAddress,
        size_t size,
        uint32_t allocationType,
        uint32_t protect,
        uint32_t preferredNode = 0xFFFFFFFFu
    ) noexcept {
        if (size == 0 || size > (SIZE_MAX - PAGE_MASK_4KB)) return NtStatus::InvalidParameter;

        // Fast-path 1: Authentic Windows NT MEM_RESET (discard dirty private pages -> instant PFN reclaim!)
        if ((allocationType & MEM_RESET) != 0u && baseAddress != 0u) {
            uint64_t resetStart = baseAddress & ~PAGE_MASK_4KB;
            size_t resetLen = (size + PAGE_MASK_4KB) & ~PAGE_MASK_4KB;
            if (resetStart < USER_SPACE_MIN || resetStart + resetLen > USER_SPACE_MAX) {
                return NtStatus::InvalidParameter;
            }
            uint32_t vadProt = 0u;
            bool found = false;
            uint64_t fl = lockVadIrqSave();
            for (size_t i = 0; i < MAX_VADS; ++i) {
                auto* v = vadPtrUnlocked(i);
                if (v && v->inUse && v->isDynamicPrivate && !v->isLargePage &&
                    resetStart >= v->startVa && (resetStart + resetLen) <= v->endVa) {
                    vadProt = v->protection;
                    found = true;
                    break;
                }
            }
            unlockVadIrqRestore(fl);
            if (found) {
                for (uint64_t va = resetStart; va < resetStart + resetLen; va += PAGE_SIZE_4KB) {
                    uint64_t raw = BareMetalPaging::getRawPte(cr3Phys, va);
                    if ((raw & PTE_PINNED) != 0 || (raw & PTE_SHARED_SECTION) != 0) continue;
                    if ((raw & PTE_PRESENT) != 0 || (raw & PTE_TRANSITION) != 0) {
                        uint64_t prot = raw & (PTE_WRITABLE | PTE_USER | PTE_NO_EXECUTE | PTE_COW);
                        if (prot == 0) prot = BareMetalPaging::win32ProtectToUserPteFlags(vadProt) & ~PTE_PRESENT;
                        BareMetalPaging::unmapVirtualPage(cr3Phys, va, true);
                        BareMetalPaging::setRawLeafPte(cr3Phys, va, prot | PTE_DEMAND_ZERO);
                    }
                }
                baseAddress = resetStart;
                return NtStatus::Success;
            }
            return NtStatus::InvalidParameter;
        }

        // Fast-path 2: Authentic Windows NT Hardware 2 MiB Large Pages (MEM_LARGE_PAGES -> PDE.PS = bit 7!)
        if ((allocationType & MEM_LARGE_PAGES) != 0u) {
            if ((allocationType & (MEM_COMMIT | MEM_RESERVE)) != (MEM_COMMIT | MEM_RESERVE)) {
                return NtStatus::InvalidParameter;
            }
            size_t aligned2Mb = (size + PAGE_MASK_2MB) & ~PAGE_MASK_2MB;
            if (aligned2Mb == 0 || aligned2Mb > (16ULL * PAGE_SIZE_2MB)) {
                return NtStatus::InvalidParameter;
            }
            uint64_t targetVa = baseAddress;
            if (targetVa == 0) {
                uint64_t fl = lockVadIrqSave();
                uint64_t alignedNext = (m_nextDynamicVa + PAGE_MASK_2MB) & ~PAGE_MASK_2MB;
                targetVa = alignedNext;
                m_nextDynamicVa = targetVa + aligned2Mb + PAGE_SIZE_2MB;
                unlockVadIrqRestore(fl);
            } else {
                if ((targetVa & PAGE_MASK_2MB) != 0) return NtStatus::InvalidParameter;
                if (targetVa < USER_SPACE_MIN || targetVa + aligned2Mb > USER_SPACE_MAX) {
                    return NtStatus::InvalidParameter;
                }
            }
            size_t vadIdx = 0u;
            BareMetalVad* vad = claimVadSlot(vadIdx);
            if (!vad) return NtStatus::InsufficientResources;

            uint64_t pteFlags = BareMetalPaging::win32ProtectToUserPteFlags(protect) & ~PTE_GUARD;
            size_t mappedChunks = 0;
            for (uint64_t off = 0; off < aligned2Mb; off += PAGE_SIZE_2MB) {
                uint64_t phys2Mb = BareMetalPfnAllocator::get().allocateLargePage2Mb();
                if (!phys2Mb || !BareMetalPaging::mapLargePage2Mb(cr3Phys, targetVa + off, phys2Mb, pteFlags)) {
                    if (phys2Mb) BareMetalPfnAllocator::get().freeLargePage2Mb(phys2Mb);
                    for (size_t r = 0; r < mappedChunks; ++r) {
                        BareMetalPaging::unmapLargePage2Mb(cr3Phys, targetVa + r * PAGE_SIZE_2MB, true);
                    }
                    releaseVadSlotByIdx(vadIdx);
                    return NtStatus::InsufficientResources;
                }
                mappedChunks++;
            }
            vad->startVa          = targetVa;
            vad->endVa            = targetVa + aligned2Mb;
            vad->allocationType   = allocationType;
            vad->protection       = protect;
            vad->initialProtect   = protect;
            vad->isStack          = false;
            vad->isSectionView    = false;
            vad->isDynamicPrivate = true;
            vad->isLargePage      = true;
            vad->isHugePage1Gb    = false;
            baseAddress           = targetVa;
            return NtStatus::Success;
        }

        size_t alignedSize = (size + PAGE_MASK_4KB) & ~PAGE_MASK_4KB;
        if (alignedSize == 0) return NtStatus::InvalidParameter;

        uint64_t targetVa = baseAddress;
        bool fromHeapPool = false;
        if (targetVa == 0) {
            uint64_t fl = lockVadIrqSave();
            if (m_heapPoolBase != 0 && (m_heapPoolOffset + alignedSize) <= m_heapPoolSize) {
                targetVa = m_heapPoolBase + m_heapPoolOffset;
                m_heapPoolOffset += alignedSize;
                fromHeapPool = true;
            } else {
                targetVa = m_nextDynamicVa;
                m_nextDynamicVa += alignedSize + PAGE_SIZE_4KB; // Include guard space
            }
            unlockVadIrqRestore(fl);
        } else {
            targetVa &= ~PAGE_MASK_4KB;
            if (targetVa < USER_SPACE_MIN || targetVa + alignedSize > USER_SPACE_MAX) {
                return NtStatus::InvalidParameter;
            }
            if (targetVa >= m_heapPoolBase && (targetVa + alignedSize) <= (m_heapPoolBase + m_heapPoolSize)) {
                fromHeapPool = true;
            }
        }

        // Find existing VAD (required when committing a sub-range inside a MEM_RESERVE region!)
        BareMetalVad* vad = nullptr;
        size_t vadIdx = 0u;
        bool existedBefore = false;
        {
            uint64_t fl = lockVadIrqSave();
            for (size_t i = 0; i < MAX_VADS; ++i) {
                auto* v = vadPtrUnlocked(i);
                if (v && v->inUse && v->startVa <= targetVa && v->endVa >= targetVa + alignedSize) {
                    vad = v;
                    vadIdx = i;
                    existedBefore = true;
                    break;
                }
            }
            unlockVadIrqRestore(fl);
        }

        if (!vad) {
            vad = claimVadSlot(vadIdx);
            if (!vad) return NtStatus::InsufficientResources;
            bool isAwe = ((allocationType & MEM_PHYSICAL) != 0u);
            bool isWw  = ((allocationType & MEM_WRITE_WATCH) != 0u);
            vad->startVa          = targetVa;
            vad->endVa            = targetVa + alignedSize;
            vad->allocationType   = allocationType;
            vad->protection       = protect;
            vad->initialProtect   = protect;
            vad->isStack          = false;
            vad->isSectionView    = false;
            vad->isDynamicPrivate = (!fromHeapPool && !isAwe);
            vad->isLargePage      = false;
            vad->isHugePage1Gb    = false;
            vad->isWriteWatch     = isWw;
            vad->isPhysicalAwe    = isAwe;
            vad->numaNode         = (preferredNode != 0xFFFFFFFFu) ? preferredNode : 0u;
            if (isAwe) {
                baseAddress = targetVa;
                return NtStatus::Success;
            }
        }

        // If MEM_COMMIT requested:
        if ((allocationType & MEM_COMMIT) && !vad->isPhysicalAwe) {
            uint64_t pteFlags = BareMetalPaging::win32ProtectToUserPteFlags(protect);
            bool twoPhaseLazyCommit = existedBefore && ((allocationType & MEM_RESERVE) == 0) && !fromHeapPool;

            if (fromHeapPool) {
                for (uint64_t va = targetVa; va < targetVa + alignedSize; va += PAGE_SIZE_4KB) {
                    BareMetalPaging::mapVirtualPage(cr3Phys, va, va, pteFlags);
                }
                vad->allocationType |= MEM_COMMIT;
            } else if (twoPhaseLazyCommit && cr3Phys != 0) {
                uint64_t dzPte = (pteFlags & ~PTE_PRESENT) | PTE_DEMAND_ZERO;
                for (uint64_t va = targetVa; va < targetVa + alignedSize; va += PAGE_SIZE_4KB) {
                    uint64_t cur = BareMetalPaging::getRawPte(cr3Phys, va);
                    if (cur == 0) {
                        if (!BareMetalPaging::setRawLeafPte(cr3Phys, va, dzPte)) {
                            return NtStatus::InsufficientResources;
                        }
                    }
                }
            } else {
                for (uint64_t va = targetVa; va < targetVa + alignedSize; va += PAGE_SIZE_4KB) {
                    uint32_t actualNode = 0u;
                    uint64_t phys = (preferredNode != 0xFFFFFFFFu)
                                  ? BareMetalPfnAllocator::get().allocatePageForNode(preferredNode, &actualNode)
                                  : BareMetalPfnAllocator::get().allocatePage();
                    if (!phys) return NtStatus::InsufficientResources;
                    if (pteFlags & PTE_GUARD) {
                        if (!BareMetalPaging::setRawLeafPte(cr3Phys, va, (phys & PTE_PHYS_MASK) | (pteFlags & ~PTE_PRESENT))) {
                            BareMetalPfnAllocator::get().freePage(phys);
                            return NtStatus::InsufficientResources;
                        }
                    } else if (!BareMetalPaging::mapVirtualPage(cr3Phys, va, phys, pteFlags)) {
                        BareMetalPfnAllocator::get().freePage(phys);
                        return NtStatus::InsufficientResources;
                    }
                    if (vad->isWriteWatch) {
                        (void)BareMetalPaging::queryAndResetPteDirtyBit(cr3Phys, va, true);
                    }
                }
                vad->allocationType |= MEM_COMMIT;
            }
        }

        baseAddress = targetVa;
        return NtStatus::Success;
    }

    /**
     * @brief Milestone 51: Extended NUMA-Aware & Hardware 1 GiB Huge Page Allocator (NtAllocateVirtualMemoryEx 0xC7).
     */
    NtStatus allocateVirtualMemoryEx(
        uint64_t  cr3Phys,
        uint64_t& baseAddress,
        size_t    size,
        uint32_t  allocationType,
        uint32_t  protect,
        uint32_t  preferredNode,
        uint64_t& outFirstPhysAddr,
        uint32_t& outActualNode,
        uint32_t& outPageSizeShift
    ) noexcept {
        outFirstPhysAddr = 0;
        outActualNode    = 0;
        outPageSizeShift = 12;
        if (size == 0) return NtStatus::InvalidParameter;

        // Path 1: Genuine Hardware 1 GiB Huge Page (PDPTE.PS = 1)
        if ((allocationType & MEM_HUGE_1GB) != 0u) {
            if ((allocationType & (MEM_COMMIT | MEM_RESERVE)) != (MEM_COMMIT | MEM_RESERVE)) {
                return NtStatus::InvalidParameter;
            }
            if (BareMetalPfnAllocator::get().getCpuSupports1Gb() == 0u) {
                return NtStatus::NotSupported;
            }
            size_t aligned1Gb = (size + PAGE_MASK_1GB) & ~PAGE_MASK_1GB;
            if (aligned1Gb == 0 || aligned1Gb > (2ULL * PAGE_SIZE_1GB)) {
                return NtStatus::InvalidParameter;
            }
            uint64_t targetVa = baseAddress;
            if (targetVa == 0) {
                uint64_t fl = lockVadIrqSave();
                for (uint64_t slot = 1; slot < 16; ++slot) {
                    uint64_t cand = 0x00000080'00000000ULL + (slot << PAGE_SHIFT_1GB);
                    bool clash = false;
                    for (size_t i = 0; i < MAX_VADS; ++i) {
                        auto* v = vadPtrUnlocked(i);
                        if (v && v->inUse && v->startVa < cand + aligned1Gb && v->endVa > cand) {
                            clash = true;
                            break;
                        }
                    }
                    if (!clash) { targetVa = cand; break; }
                }
                unlockVadIrqRestore(fl);
                if (targetVa == 0) return NtStatus::InsufficientResources;
            } else {
                if ((targetVa & PAGE_MASK_1GB) != 0 || targetVa < USER_SPACE_MIN || targetVa + aligned1Gb > USER_SPACE_MAX) {
                    return NtStatus::InvalidParameter;
                }
            }
            size_t vadIdx = 0u;
            BareMetalVad* vad = claimVadSlot(vadIdx);
            if (!vad) return NtStatus::InsufficientResources;

            uint64_t pteFlags = BareMetalPaging::win32ProtectToUserPteFlags(protect) & ~PTE_GUARD;
            uint64_t firstPhys = 0;
            uint32_t nodeGot = 0;
            size_t mapped = 0;
            for (uint64_t off = 0; off < aligned1Gb; off += PAGE_SIZE_1GB) {
                uint32_t nId = 0;
                uint64_t phys1Gb = BareMetalPfnAllocator::get().allocateHugePage1Gb(preferredNode, &nId);
                if (!phys1Gb || !BareMetalPaging::mapHugePage1Gb(cr3Phys, targetVa + off, phys1Gb, pteFlags)) {
                    if (phys1Gb) BareMetalPfnAllocator::get().freeHugePage1Gb(phys1Gb);
                    for (size_t r = 0; r < mapped; ++r) {
                        BareMetalPaging::unmapHugePage1Gb(cr3Phys, targetVa + r * PAGE_SIZE_1GB, true);
                    }
                    releaseVadSlotByIdx(vadIdx);
                    return NtStatus::InsufficientResources;
                }
                if (mapped == 0) { firstPhys = phys1Gb; nodeGot = nId; }
                mapped++;
            }
            vad->startVa          = targetVa;
            vad->endVa            = targetVa + aligned1Gb;
            vad->allocationType   = allocationType;
            vad->protection       = protect;
            vad->initialProtect   = protect;
            vad->isStack          = false;
            vad->isSectionView    = false;
            vad->isDynamicPrivate = true;
            vad->isLargePage      = false;
            vad->isHugePage1Gb    = true;
            vad->numaNode         = nodeGot;
            baseAddress           = targetVa;
            outFirstPhysAddr      = firstPhys;
            outActualNode         = nodeGot;
            outPageSizeShift      = 30;
            return NtStatus::Success;
        }

        // Path 2: 2 MiB Large Pages
        if ((allocationType & MEM_LARGE_PAGES) != 0u) {
            NtStatus st = allocateVirtualMemory(cr3Phys, baseAddress, size, allocationType, protect);
            if (NT_SUCCESS(st)) {
                outFirstPhysAddr = BareMetalPaging::getPhysicalAddress(cr3Phys, baseAddress);
                outActualNode    = 0;
                outPageSizeShift = 21;
            }
            return st;
        }

        // Path 3: NUMA-Aware 4 KiB VirtualAllocExNuma (genuine ACPI SRAT physical node targeting!)
        size_t alignedSize = (size + PAGE_MASK_4KB) & ~PAGE_MASK_4KB;
        if (alignedSize == 0 || alignedSize > (64ULL * 1024ULL * 1024ULL)) return NtStatus::InvalidParameter;

        uint64_t targetVa = baseAddress;
        if (targetVa == 0) {
            uint64_t fl = lockVadIrqSave();
            targetVa = m_nextDynamicVa;
            m_nextDynamicVa += alignedSize + PAGE_SIZE_4KB;
            unlockVadIrqRestore(fl);
        } else {
            targetVa &= ~PAGE_MASK_4KB;
            if (targetVa < USER_SPACE_MIN || targetVa + alignedSize > USER_SPACE_MAX) return NtStatus::InvalidParameter;
        }
        size_t vadIdx = 0u;
        BareMetalVad* vad = claimVadSlot(vadIdx);
        if (!vad) return NtStatus::InsufficientResources;

        uint64_t pteFlags = BareMetalPaging::win32ProtectToUserPteFlags(protect);
        uint64_t firstPhys = 0;
        uint32_t firstNode = 0;
        if (allocationType & MEM_COMMIT) {
            for (uint64_t off = 0; off < alignedSize; off += PAGE_SIZE_4KB) {
                uint32_t nodeId = 0;
                uint64_t phys = BareMetalPfnAllocator::get().allocatePageForNode(preferredNode, &nodeId);
                if (!phys || !BareMetalPaging::mapVirtualPage(cr3Phys, targetVa + off, phys, pteFlags)) {
                    if (phys) BareMetalPfnAllocator::get().freePage(phys);
                    for (uint64_t r = 0; r < off; r += PAGE_SIZE_4KB) {
                        BareMetalPaging::unmapVirtualPage(cr3Phys, targetVa + r, true);
                    }
                    releaseVadSlotByIdx(vadIdx);
                    return NtStatus::InsufficientResources;
                }
                if (off == 0) { firstPhys = phys; firstNode = nodeId; }
            }
        }
        vad->startVa          = targetVa;
        vad->endVa            = targetVa + alignedSize;
        vad->allocationType   = allocationType;
        vad->protection       = protect;
        vad->initialProtect   = protect;
        vad->isStack          = false;
        vad->isSectionView    = false;
        vad->isDynamicPrivate = true;
        vad->isLargePage      = false;
        vad->isHugePage1Gb    = false;
        vad->numaNode         = firstNode;
        baseAddress           = targetVa;
        outFirstPhysAddr      = firstPhys;
        outActualNode         = firstNode;
        outPageSizeShift      = 12;
        return NtStatus::Success;
    }

    /**
     * @brief Free or decommit a virtual memory region (NtFreeVirtualMemory).
     */
    NtStatus freeVirtualMemory(
        uint64_t cr3Phys,
        uint64_t baseAddress,
        size_t size,
        uint32_t freeType
    ) noexcept {
        if (baseAddress == 0) return NtStatus::InvalidParameter;
        baseAddress &= ~PAGE_MASK_4KB;
        size_t alignedSize = (size > 0) ? ((size + PAGE_MASK_4KB) & ~PAGE_MASK_4KB) : 0;
        bool inHeapPool = (m_heapPoolBase != 0 && baseAddress >= m_heapPoolBase && (baseAddress + alignedSize) <= (m_heapPoolBase + m_heapPoolSize));

        size_t foundIdx = MAX_VADS;
        BareMetalVad snap{};
        {
            uint64_t fl = lockVadIrqSave();
            for (size_t i = 0; i < MAX_VADS; ++i) {
                auto* v = vadPtrUnlocked(i);
                if (v && v->inUse && v->startVa <= baseAddress && v->endVa > baseAddress) {
                    if (v->isSectionView) {
                        unlockVadIrqRestore(fl);
                        return NtStatus::InvalidParameter;
                    }
                    foundIdx = i;
                    snap = *v;
                    break;
                }
            }
            unlockVadIrqRestore(fl);
        }
        if (foundIdx >= MAX_VADS) return NtStatus::InvalidParameter;

        if (freeType & MEM_RELEASE) {
            if (snap.isHugePage1Gb) {
                for (uint64_t va = snap.startVa; va < snap.endVa; va += PAGE_SIZE_1GB) {
                    BareMetalPaging::unmapHugePage1Gb(cr3Phys, va, true);
                }
                releaseVadSlotByIdx(foundIdx);
            } else if (snap.isLargePage) {
                for (uint64_t va = snap.startVa; va < snap.endVa; va += PAGE_SIZE_2MB) {
                    BareMetalPaging::unmapLargePage2Mb(cr3Phys, va, true);
                }
                releaseVadSlotByIdx(foundIdx);
            } else if (snap.isPhysicalAwe) {
                // Unmap AWE window PTEs WITHOUT freeing physical PFNs (owned by FreeUserPhysicalPages!)
                for (uint64_t va = snap.startVa; va < snap.endVa; va += PAGE_SIZE_4KB) {
                    BareMetalPaging::unmapVirtualPage(cr3Phys, va, false);
                }
                releaseVadSlotByIdx(foundIdx);
            } else if (!inHeapPool) {
                for (uint64_t va = snap.startVa; va < snap.endVa; va += PAGE_SIZE_4KB) {
                    BareMetalPaging::unmapVirtualPage(cr3Phys, va, true);
                }
                releaseVadSlotByIdx(foundIdx);
            }
        } else if (freeType & MEM_DECOMMIT) {
            size_t decommitLen = (alignedSize > 0) ? alignedSize : static_cast<size_t>(snap.endVa - baseAddress);
            uint64_t decommitEnd = baseAddress + decommitLen;
            if (decommitEnd > snap.endVa) decommitEnd = snap.endVa;
            if (!inHeapPool) {
                for (uint64_t va = baseAddress; va < decommitEnd; va += PAGE_SIZE_4KB) {
                    BareMetalPaging::unmapVirtualPage(cr3Phys, va, true);
                }
            }
            if (baseAddress == snap.startVa && decommitEnd == snap.endVa) {
                uint64_t fl = lockVadIrqSave();
                if (auto* v = vadPtrUnlocked(foundIdx); v && v->inUse) {
                    v->allocationType &= ~MEM_COMMIT;
                }
                unlockVadIrqRestore(fl);
            }
        }
        return NtStatus::Success;
    }

    /**
     * @brief Reserve a non-overlapping private virtual range inside this process's VAD table
     *        for an NT Section Object view (NtMapViewOfSection).
     */
    [[nodiscard]] uint64_t allocateSectionVa(size_t alignedSize, uint32_t protect) noexcept {
        if (alignedSize == 0 || (alignedSize & PAGE_MASK_4KB) != 0) return 0;
        size_t vadIdx = 0u;
        BareMetalVad* vad = claimVadSlot(vadIdx);
        if (!vad) return 0;
        uint64_t fl = lockVadIrqSave();
        uint64_t targetVa = m_nextDynamicVa;
        if (targetVa < USER_SPACE_MIN || targetVa + alignedSize > USER_SPACE_MAX) {
            unlockVadIrqRestore(fl);
            releaseVadSlotByIdx(vadIdx);
            return 0;
        }
        m_nextDynamicVa += alignedSize + PAGE_SIZE_4KB; // +1 guard page
        unlockVadIrqRestore(fl);
        vad->startVa          = targetVa;
        vad->endVa            = targetVa + alignedSize;
        vad->allocationType   = MEM_COMMIT | MEM_RESERVE;
        vad->protection       = protect;
        vad->initialProtect   = protect;
        vad->isStack          = false;
        vad->isSectionView    = true;
        vad->isDynamicPrivate = false;
        vad->isLargePage      = false;
        vad->isHugePage1Gb    = false;
        return targetVa;
    }

    /**
     * @brief Remove a section view VAD upon NtUnmapViewOfSection.
     */
    bool removeSectionVad(uint64_t startVa) noexcept {
        startVa &= ~PAGE_MASK_4KB;
        size_t foundIdx = MAX_VADS;
        {
            uint64_t fl = lockVadIrqSave();
            for (size_t i = 0; i < MAX_VADS; ++i) {
                auto* v = vadPtrUnlocked(i);
                if (v && v->inUse && v->isSectionView && v->startVa == startVa) {
                    foundIdx = i;
                    break;
                }
            }
            unlockVadIrqRestore(fl);
        }
        if (foundIdx >= MAX_VADS) return false;
        releaseVadSlotByIdx(foundIdx);
        return true;
    }

    /**
     * @brief Milestone 83: Reserve a Windows 10/11 Virtual Memory Placeholder (VirtualAlloc2 MEM_RESERVE_PLACEHOLDER).
     */
    NtStatus reservePlaceholder(uint64_t desiredVa, size_t sizeBytes, uint64_t& outBaseVa) noexcept {
        outBaseVa = 0ULL;
        if (sizeBytes == 0 || sizeBytes > (64ULL * 1024ULL * 1024ULL)) return NtStatus::InvalidParameter;
        size_t alignedSize = (sizeBytes + PAGE_MASK_4KB) & ~PAGE_MASK_4KB;
        if (alignedSize == 0) return NtStatus::InvalidParameter;

        size_t vadIdx = 0u;
        BareMetalVad* vad = claimVadSlot(vadIdx);
        if (!vad) return NtStatus::InsufficientResources;

        uint64_t targetVa = desiredVa;
        uint64_t fl = lockVadIrqSave();
        if (targetVa == 0ULL) {
            // Align placeholder allocations on canonical 64 KiB Windows allocation granularity!
            uint64_t alignedNext = (m_nextDynamicVa + 0xFFFFULL) & ~0xFFFFULL;
            if (alignedNext < USER_SPACE_MIN || alignedNext + alignedSize > USER_SPACE_MAX) {
                unlockVadIrqRestore(fl);
                releaseVadSlotByIdx(vadIdx);
                return NtStatus::InsufficientResources;
            }
            targetVa = alignedNext;
            m_nextDynamicVa = ((targetVa + alignedSize + 0x10000ULL) + 0xFFFFULL) & ~0xFFFFULL;
        } else {
            targetVa &= ~PAGE_MASK_4KB;
            if (targetVa < USER_SPACE_MIN || targetVa + alignedSize > USER_SPACE_MAX) {
                unlockVadIrqRestore(fl);
                releaseVadSlotByIdx(vadIdx);
                return NtStatus::InvalidParameter;
            }
            for (size_t i = 0; i < MAX_VADS; ++i) {
                auto* v = vadPtrUnlocked(i);
                if (v && v->inUse && i != vadIdx && v->startVa < targetVa + alignedSize && v->endVa > targetVa) {
                    unlockVadIrqRestore(fl);
                    releaseVadSlotByIdx(vadIdx);
                    return NtStatus::InvalidParameter;
                }
            }
        }
        vad->startVa          = targetVa;
        vad->endVa            = targetVa + alignedSize;
        vad->allocationType   = MEM_RESERVE | MEM_RESERVE_PLACEHOLDER;
        vad->protection       = PAGE_NOACCESS;
        vad->initialProtect   = PAGE_NOACCESS;
        vad->isStack          = false;
        vad->isSectionView    = false;
        vad->isDynamicPrivate = true;
        vad->isLargePage      = false;
        vad->isHugePage1Gb    = false;
        vad->numaNode         = 0u;
        vad->isPlaceholder    = true;
        vad->isOffered        = false;
        unlockVadIrqRestore(fl);
        outBaseVa = targetVa;
        return NtStatus::Success;
    }

    /**
     * @brief Milestone 83: Split a Virtual Memory Placeholder into 2 or 3 adjacent placeholders
     *        (VirtualFree(..., MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER)).
     */
    NtStatus splitPlaceholder(uint64_t splitBaseVa, size_t splitSize) noexcept {
        if (splitBaseVa == 0ULL || splitSize == 0) return NtStatus::InvalidParameter;
        splitBaseVa &= ~PAGE_MASK_4KB;
        size_t alignedLen = (splitSize + PAGE_MASK_4KB) & ~PAGE_MASK_4KB;
        if (alignedLen == 0 || splitBaseVa + alignedLen < splitBaseVa) return NtStatus::InvalidParameter;
        uint64_t splitEnd = splitBaseVa + alignedLen;

        // Pre-claim up to 2 spare VAD slots outside m_vadLock (acyclic lock order!)
        size_t spareIdx1 = MAX_VADS, spareIdx2 = MAX_VADS;
        BareMetalVad* spare1 = claimVadSlot(spareIdx1);
        if (!spare1) return NtStatus::InsufficientResources;
        BareMetalVad* spare2 = claimVadSlot(spareIdx2);

        bool usedSpare1 = false, usedSpare2 = false;
        NtStatus res = NtStatus::InvalidParameter;

        uint64_t fl = lockVadIrqSave();
        for (size_t i = 0; i < MAX_VADS; ++i) {
            auto* v = vadPtrUnlocked(i);
            if (!v || !v->inUse || !v->isPlaceholder) continue;
            if (i == spareIdx1 || i == spareIdx2) continue;
            if (splitBaseVa >= v->startVa && splitEnd <= v->endVa) {
                uint64_t origStart = v->startVa;
                uint64_t origEnd   = v->endVa;
                if (splitBaseVa == origStart && splitEnd == origEnd) {
                    // Splitting entire placeholder into itself is a no-op invalid split on Windows
                    res = NtStatus::InvalidParameter;
                    break;
                }
                auto initPh = [](BareMetalVad* dst, uint64_t s, uint64_t e) noexcept {
                    dst->startVa          = s;
                    dst->endVa            = e;
                    dst->allocationType   = MEM_RESERVE | MEM_RESERVE_PLACEHOLDER;
                    dst->protection       = PAGE_NOACCESS;
                    dst->initialProtect   = PAGE_NOACCESS;
                    dst->isStack          = false;
                    dst->isSectionView    = false;
                    dst->isDynamicPrivate = true;
                    dst->isLargePage      = false;
                    dst->isHugePage1Gb    = false;
                    dst->numaNode         = 0u;
                    dst->isPlaceholder    = true;
                    dst->isOffered        = false;
                };
                if (splitBaseVa == origStart) {
                    // Prefix split: [origStart, splitEnd) + [splitEnd, origEnd)
                    v->startVa = splitEnd;
                    initPh(spare1, origStart, splitEnd);
                    usedSpare1 = true;
                    res = NtStatus::Success;
                } else if (splitEnd == origEnd) {
                    // Suffix split: [origStart, splitBaseVa) + [splitBaseVa, origEnd)
                    v->endVa = splitBaseVa;
                    initPh(spare1, splitBaseVa, origEnd);
                    usedSpare1 = true;
                    res = NtStatus::Success;
                } else {
                    // Middle split: [origStart, splitBaseVa) + [splitBaseVa, splitEnd) + [splitEnd, origEnd)
                    if (!spare2) {
                        res = NtStatus::InsufficientResources;
                        break;
                    }
                    v->endVa = splitBaseVa;
                    initPh(spare1, splitBaseVa, splitEnd);
                    initPh(spare2, splitEnd, origEnd);
                    usedSpare1 = true;
                    usedSpare2 = true;
                    res = NtStatus::Success;
                }
                break;
            }
        }
        unlockVadIrqRestore(fl);

        if (!usedSpare1 && spareIdx1 < MAX_VADS) releaseVadSlotByIdx(spareIdx1);
        if (!usedSpare2 && spareIdx2 < MAX_VADS) releaseVadSlotByIdx(spareIdx2);
        return res;
    }

    /**
     * @brief Milestone 83: Coalesce 2+ contiguous placeholders into one unified placeholder
     *        (VirtualFree(..., MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS)).
     */
    NtStatus coalescePlaceholders(uint64_t baseVa, size_t totalSize) noexcept {
        if (baseVa == 0ULL || totalSize == 0) return NtStatus::InvalidParameter;
        baseVa &= ~PAGE_MASK_4KB;
        size_t alignedLen = (totalSize + PAGE_MASK_4KB) & ~PAGE_MASK_4KB;
        if (alignedLen == 0 || baseVa + alignedLen < baseVa) return NtStatus::InvalidParameter;
        uint64_t targetEnd = baseVa + alignedLen;

        size_t chainIdx[32]{};
        size_t chainCount = 0u;
        uint64_t fl = lockVadIrqSave();
        uint64_t cur = baseVa;
        while (cur < targetEnd && chainCount < 32u) {
            bool foundNext = false;
            for (size_t i = 0; i < MAX_VADS; ++i) {
                auto* v = vadPtrUnlocked(i);
                if (v && v->inUse && v->isPlaceholder && v->startVa == cur && v->endVa <= targetEnd) {
                    chainIdx[chainCount++] = i;
                    cur = v->endVa;
                    foundNext = true;
                    break;
                }
            }
            if (!foundNext) break;
        }
        if (cur != targetEnd || chainCount < 2u) {
            unlockVadIrqRestore(fl);
            return NtStatus::InvalidParameter;
        }
        // Expand first placeholder to cover entire coalesced range & invalidate secondary entries
        if (auto* first = vadPtrUnlocked(chainIdx[0])) {
            first->endVa = targetEnd;
        }
        unlockVadIrqRestore(fl);
        for (size_t k = 1u; k < chainCount; ++k) {
            releaseVadSlotByIdx(chainIdx[k]);
        }
        return NtStatus::Success;
    }

    /**
     * @brief Milestone 83: Replace an exact placeholder VAD with a private allocation
     *        (VirtualAlloc2(..., MEM_RESERVE | MEM_COMMIT | MEM_REPLACE_PLACEHOLDER, protect)).
     */
    NtStatus replacePlaceholderPrivate(
        uint64_t cr3Phys,
        uint64_t baseVa,
        size_t sizeBytes,
        uint32_t allocType,
        uint32_t protect
    ) noexcept {
        if (cr3Phys == 0ULL || baseVa == 0ULL || sizeBytes == 0) return NtStatus::InvalidParameter;
        baseVa &= ~PAGE_MASK_4KB;
        size_t alignedSize = (sizeBytes + PAGE_MASK_4KB) & ~PAGE_MASK_4KB;
        if (alignedSize == 0 || baseVa + alignedSize > USER_SPACE_MAX) return NtStatus::InvalidParameter;

        size_t foundIdx = MAX_VADS;
        {
            uint64_t fl = lockVadIrqSave();
            for (size_t i = 0; i < MAX_VADS; ++i) {
                auto* v = vadPtrUnlocked(i);
                if (v && v->inUse && v->isPlaceholder &&
                    v->startVa == baseVa && (v->endVa - v->startVa) == alignedSize) {
                    foundIdx = i;
                    break;
                }
            }
            unlockVadIrqRestore(fl);
        }
        if (foundIdx >= MAX_VADS) return NtStatus::InvalidParameter;

        if ((allocType & MEM_COMMIT) != 0u) {
            uint64_t pteFlags = BareMetalPaging::win32ProtectToUserPteFlags(protect);
            for (uint64_t va = baseVa; va < baseVa + alignedSize; va += PAGE_SIZE_4KB) {
                uint64_t phys = BareMetalPfnAllocator::get().allocatePage();
                if (phys == 0ULL || !BareMetalPaging::mapVirtualPage(cr3Phys, va, phys, pteFlags)) {
                    if (phys != 0ULL) BareMetalPfnAllocator::get().freePage(phys);
                    for (uint64_t r = baseVa; r < va; r += PAGE_SIZE_4KB) {
                        BareMetalPaging::unmapVirtualPage(cr3Phys, r, true);
                    }
                    return NtStatus::InsufficientResources;
                }
            }
        }

        uint64_t fl = lockVadIrqSave();
        if (auto* v = vadPtrUnlocked(foundIdx); v && v->inUse && v->isPlaceholder) {
            v->isPlaceholder    = false;
            v->isOffered        = false;
            v->isSectionView    = false;
            v->isDynamicPrivate = true;
            v->allocationType   = (allocType & ~MEM_REPLACE_PLACEHOLDER) | MEM_RESERVE;
            v->protection       = protect;
            v->initialProtect   = protect;
        }
        unlockVadIrqRestore(fl);
        return NtStatus::Success;
    }

    /**
     * @brief Milestone 83: Atomically convert an exact placeholder VAD into a Section View VAD
     *        for MapViewOfFile3(..., MEM_REPLACE_PLACEHOLDER, ...).
     */
    bool replacePlaceholderForSection(uint64_t baseVa, size_t alignedSize, uint32_t protect) noexcept {
        if (baseVa == 0ULL || alignedSize == 0 || (baseVa & PAGE_MASK_4KB) != 0 || (alignedSize & PAGE_MASK_4KB) != 0) {
            return false;
        }
        uint64_t fl = lockVadIrqSave();
        for (size_t i = 0; i < MAX_VADS; ++i) {
            auto* v = vadPtrUnlocked(i);
            if (v && v->inUse && v->isPlaceholder &&
                v->startVa == baseVa && (v->endVa - v->startVa) == alignedSize) {
                v->isPlaceholder    = false;
                v->isOffered        = false;
                v->isSectionView    = true;
                v->isDynamicPrivate = false;
                v->allocationType   = MEM_COMMIT | MEM_RESERVE;
                v->protection       = protect;
                v->initialProtect   = protect;
                unlockVadIrqRestore(fl);
                return true;
            }
        }
        unlockVadIrqRestore(fl);
        return false;
    }

    /**
     * @brief Rollback helper if MapViewOfFile3 fails PTE mapping after replacing a placeholder VAD.
     */
    void restoreSectionVadToPlaceholder(uint64_t baseVa) noexcept {
        baseVa &= ~PAGE_MASK_4KB;
        uint64_t fl = lockVadIrqSave();
        for (size_t i = 0; i < MAX_VADS; ++i) {
            auto* v = vadPtrUnlocked(i);
            if (v && v->inUse && v->isSectionView && v->startVa == baseVa) {
                v->isSectionView    = false;
                v->isDynamicPrivate = true;
                v->isPlaceholder    = true;
                v->allocationType   = MEM_RESERVE | MEM_RESERVE_PLACEHOLDER;
                v->protection       = PAGE_NOACCESS;
                v->initialProtect   = PAGE_NOACCESS;
                break;
            }
        }
        unlockVadIrqRestore(fl);
    }

    /**
     * @brief Milestone 83: Windows 8.1/10/11 OfferVirtualMemory (op=1), ReclaimVirtualMemory (op=2),
     *        & DiscardVirtualMemory (op=3) operating directly on physical PFNs via hardware CR3!
     */
    NtStatus offerReclaimDiscardPages(
        uint64_t cr3Phys,
        uint64_t baseVa,
        size_t sizeBytes,
        uint32_t op,
        uint32_t& outPagesAffected
    ) noexcept {
        outPagesAffected = 0u;
        if (cr3Phys == 0ULL || baseVa == 0ULL || sizeBytes == 0 || (baseVa & PAGE_MASK_4KB) != 0) {
            return NtStatus::InvalidParameter;
        }
        size_t alignedSize = (sizeBytes + PAGE_MASK_4KB) & ~PAGE_MASK_4KB;
        if (alignedSize == 0 || baseVa + alignedSize > USER_SPACE_MAX) return NtStatus::InvalidParameter;

        size_t foundIdx = MAX_VADS;
        {
            uint64_t fl = lockVadIrqSave();
            for (size_t i = 0; i < MAX_VADS; ++i) {
                auto* v = vadPtrUnlocked(i);
                if (v && v->inUse && !v->isPlaceholder && !v->isSectionView &&
                    baseVa >= v->startVa && (baseVa + alignedSize) <= v->endVa) {
                    foundIdx = i;
                    if (op == 1u) v->isOffered = true;
                    else if (op == 2u || op == 3u) v->isOffered = false;
                    break;
                }
            }
            unlockVadIrqRestore(fl);
        }
        if (foundIdx >= MAX_VADS) return NtStatus::InvalidParameter;

        uint32_t pages = 0u;
        for (uint64_t va = baseVa; va < baseVa + alignedSize; va += PAGE_SIZE_4KB) {
            uint64_t raw = BareMetalPaging::getRawPte(cr3Phys, va);
            if ((raw & PTE_PRESENT) == 0ULL) continue;
            if (op == 3u) {
                // DiscardVirtualMemory: scrub physical PFN contents via identity-mapped PA (SMAP safe!)
                uint64_t phys = raw & PTE_PHYS_MASK;
                if (phys >= PFN_POOL_PHYS_BASE && (raw & PTE_WRITABLE) != 0ULL) {
                    std::memset(reinterpret_cast<void*>(phys), 0, PAGE_SIZE_4KB);
                }
            }
            ++pages;
        }
        outPagesAffected = pages;
        return NtStatus::Success;
    }

    /**
     * @brief Change hardware x86-64 PTE protection on a committed VAD range (NtProtectVirtualMemory 0x50).
     */
    NtStatus protectVirtualMemory(
        uint64_t cr3Phys,
        uint64_t baseAddress,
        size_t size,
        uint32_t newProtect,
        uint32_t& outOldProtect
    ) noexcept {
        outOldProtect = 0;
        if (cr3Phys == 0 || baseAddress < USER_SPACE_MIN || size == 0 || size > (SIZE_MAX - PAGE_MASK_4KB)) {
            return NtStatus::InvalidParameter;
        }
        uint32_t baseProt = newProtect & 0xFFu;
        uint32_t guardBit = newProtect & PAGE_GUARD;
        if (baseProt != PAGE_NOACCESS && baseProt != PAGE_READONLY && baseProt != PAGE_READWRITE &&
            baseProt != PAGE_WRITECOPY && baseProt != PAGE_EXECUTE && baseProt != PAGE_EXECUTE_READ &&
            baseProt != PAGE_EXECUTE_READWRITE && baseProt != PAGE_EXECUTE_WRITECOPY) {
            return NtStatus::InvalidParameter;
        }
        if (guardBit != 0 && baseProt == PAGE_NOACCESS) {
            return NtStatus::InvalidParameter;
        }
        uint64_t alignedStart = baseAddress & ~PAGE_MASK_4KB;
        uint64_t endReq = baseAddress + size;
        if (endReq < baseAddress) return NtStatus::InvalidParameter;
        uint64_t alignedEnd = (endReq + PAGE_MASK_4KB) & ~PAGE_MASK_4KB;
        if (alignedEnd <= alignedStart || alignedEnd > USER_SPACE_MAX) {
            return NtStatus::InvalidParameter;
        }

        size_t foundIdx = MAX_VADS;
        BareMetalVad snap{};
        {
            uint64_t fl = lockVadIrqSave();
            for (size_t i = 0; i < MAX_VADS; ++i) {
                auto* v = vadPtrUnlocked(i);
                if (v && v->inUse && alignedStart >= v->startVa && alignedEnd <= v->endVa) {
                    foundIdx = i;
                    snap = *v;
                    break;
                }
            }
            unlockVadIrqRestore(fl);
        }
        if (foundIdx >= MAX_VADS) return NtStatus::InvalidParameter;

        uint64_t firstPte = BareMetalPaging::getRawPte(cr3Phys, alignedStart);
        if (firstPte == 0) {
            return NtStatus::InvalidParameter;
        }
        if (snap.isSectionView &&
            (snap.initialProtect & 0xFFu) == PAGE_READONLY &&
            (baseProt == PAGE_READWRITE || baseProt == PAGE_EXECUTE_READWRITE)) {
            return NtStatus::AccessDenied;
        }
        outOldProtect = BareMetalPaging::userPteFlagsToWin32Protect(firstPte, snap.protection);
        uint64_t pteFlags = BareMetalPaging::win32ProtectToUserPteFlags(baseProt | guardBit);
        uint32_t updated = BareMetalPaging::protectPageRange(
            cr3Phys, alignedStart, static_cast<size_t>(alignedEnd - alignedStart), pteFlags
        );
        if (updated == 0) {
            return NtStatus::InvalidParameter;
        }
        if (alignedStart == snap.startVa && alignedEnd == snap.endVa) {
            uint64_t fl = lockVadIrqSave();
            if (auto* v = vadPtrUnlocked(foundIdx); v && v->inUse) {
                v->protection = baseProt | guardBit;
            }
            unlockVadIrqRestore(fl);
        }
        return NtStatus::Success;
    }

    /**
     * @brief Find the VAD covering a given virtual address.
     */
    [[nodiscard]] const BareMetalVad* findVad(uint64_t va) const noexcept {
        uint64_t fl = lockVadIrqSave();
        const BareMetalVad* hit = nullptr;
        for (size_t i = 0; i < MAX_VADS; ++i) {
            const auto* v = vadPtrUnlocked(i);
            if (v && v->inUse && va >= v->startVa && va < v->endVa) {
                hit = v;
                break;
            }
        }
        unlockVadIrqRestore(fl);
        return hit;
    }

    /**
     * @brief Overflow-safe Ring-3 buffer probe (prevents 64-bit addr+len wraparound & kernel-range spoofing).
     */
    [[nodiscard]] bool probeUserRange(uint64_t va, uint64_t len, bool requireWrite = false) const noexcept {
        if (va < USER_SPACE_MIN || va >= USER_SPACE_MAX) return false;
        const auto* vad = findVad(va);
        if (!vad) return false;
        if (len > (vad->endVa - va)) return false;
        if (requireWrite && (vad->protection & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)) == 0) return false;
        return true;
    }

    [[nodiscard]] size_t getActiveVadCount() const noexcept {
        uint64_t fl = lockVadIrqSave();
        size_t count = 0;
        for (size_t i = 0; i < MAX_VADS; ++i) {
            const auto* v = vadPtrUnlocked(i);
            if (v && v->inUse) count++;
        }
        unlockVadIrqRestore(fl);
        return count;
    }

    [[nodiscard]] const BareMetalVad* getVad(size_t index) const noexcept {
        if (index >= MAX_VADS) return nullptr;
        const auto* v = vadPtrUnlocked(index);
        return (v && v->inUse) ? v : nullptr;
    }
};

// ============================================================================
// 4. Memory Manager Master Executive & Telemetry
// ============================================================================

struct MmTelemetry {
    uint64_t pageFaultCount{0};
    uint64_t demandPagesResolved{0};
    uint64_t cowSplits{0};
    uint64_t guardViolations{0};
    uint64_t stackExpansions{0};
    uint64_t accessViolations{0};
    uint64_t syscallAllocCount{0};
    uint64_t syscallFreeCount{0};
    uint64_t totalBytesAllocated{0};
    uint64_t lastFaultVa{0};
    uint64_t lastFaultRip{0};
    uint64_t transitionFaults{0};      // Total transparent HMB 2.0 PTE_TRANSITION fault-ins (all cores)
    uint64_t apTransitionFaults{0};    // Physical AP Core 1..3 transparent HMB 2.0 fault-ins
    uint64_t workingSetTrims{0};       // EmptyWorkingSet / SetProcessWorkingSetSize trim passes
    uint64_t pagesTrimmed{0};          // Total pages evicted to HMB 2.0 via working-set trim
    uint64_t resetPagesDiscarded{0};   // Total pages reclaimed via VirtualAlloc(MEM_RESET)
    uint64_t flushedSectionPages{0};   // Total dirty mapped section pages flushed via NtFlushVirtualMemory
};

enum class PageFaultResult : uint8_t {
    ResolvedSilent     = 0, // Demand-zero, CoW split, or automatic stack expansion -> IRETQ silently
    GuardPageViolation = 1, // One-shot PAGE_GUARD stripped -> deliver STATUS_GUARD_PAGE_VIOLATION (0x80000001)
    StackOverflow      = 2, // Hit hard bottom of stack reservation -> deliver STATUS_STACK_OVERFLOW (0xC00000FD)
    AccessViolation    = 3  // Fatal RO write, NX fetch, NOACCESS, uncommitted MEM_RESERVE, or NULL -> 0xC0000005
};

class BareMetalMemoryManager {
private:
    MmTelemetry m_telemetry{};
    bool        m_initialized{false};

public:
    static BareMetalMemoryManager& get() noexcept {
        static BareMetalMemoryManager instance;
        return instance;
    }

    void initialize() noexcept {
        if (!BareMetalPfnAllocator::get().isSeededFromUefi()) {
            BareMetalPfnAllocator::get().initialize();
        }
        BareMetalVadTable::get().initialize();
        hmb_pagefile::HmbPagefileManager::get().initialize();
        m_telemetry = MmTelemetry{};
        m_initialized = true;
    }

    /**
     * @brief Page out an active virtual page to the Haven Memory Bus (HMB 2.0) 4-tier store.
     */
    bool pageOutVirtualAddress(uint64_t cr3Phys, uint64_t va) noexcept {
        uint64_t raw = BareMetalPaging::getRawPte(cr3Phys, va);
        if ((raw & PTE_PRESENT) == 0) return false;
        if ((raw & (PTE_PINNED | PTE_SHARED_SECTION | PTE_LARGE_PAGE | PTE_GUARD)) != 0) return false;
        uint64_t phys = raw & PTE_PHYS_MASK;
        if (phys < PFN_POOL_PHYS_BASE) return false;
        if (BareMetalPfnAllocator::get().isPageLocked(phys)) return false;

        auto& hmb = hmb_pagefile::HmbPagefileManager::get();
        uint64_t slot = hmb.allocateSlot(hmb_pagefile::HmbTier::DirtyHeap);
        if (slot == UINT64_MAX) return false;

        bool writeOk = hmb.writePage(slot, reinterpret_cast<const void*>(phys), hmb_pagefile::HmbTier::DirtyHeap);
        if (!writeOk) {
            hmb.freeSlot(slot);
            return false;
        }

        if (!BareMetalPaging::setTransitionPte(cr3Phys, va, static_cast<uint32_t>(slot))) {
            hmb.freeSlot(slot);
            return false;
        }
        BareMetalPfnAllocator::get().freePage(phys);
        return true;
    }

    /**
     * @brief Move an active dirty private page onto the NT Modified Page List with a soft-fault
     *        Transition PTE (P=0, PTE_TRANSITION | PTE_MODIFIED_LIST, physical PFN preserved).
     */
    bool movePageToModifiedList(uint64_t cr3Phys, uint64_t va) noexcept {
        uint64_t raw = BareMetalPaging::getRawPte(cr3Phys, va);
        if ((raw & PTE_PRESENT) == 0) return false;
        if ((raw & (PTE_PINNED | PTE_SHARED_SECTION | PTE_LARGE_PAGE | PTE_GUARD)) != 0) return false;
        uint64_t phys = raw & PTE_PHYS_MASK;
        if (phys < PFN_POOL_PHYS_BASE) return false;
        if (BareMetalPfnAllocator::get().isPageLocked(phys)) return false;

        uint64_t savedFlags = raw & (PTE_WRITABLE | PTE_USER | PTE_NO_EXECUTE | PTE_COW);
        if (savedFlags == 0) savedFlags = PTE_USER | PTE_WRITABLE | PTE_NO_EXECUTE;
        uint64_t modPte = (phys & PTE_PHYS_MASK) | savedFlags | PTE_TRANSITION | PTE_MODIFIED_LIST;
        if (!BareMetalPageListStore::get().enqueueModified(cr3Phys & PTE_PHYS_MASK, va & ~PAGE_MASK_4KB, phys, savedFlags)) {
            return false;
        }
        if (!BareMetalPaging::setRawLeafPte(cr3Phys, va, modPte)) {
            NtPageListEntry undo{};
            BareMetalPageListStore::get().reclaimModified(cr3Phys & PTE_PHYS_MASK, va & ~PAGE_MASK_4KB, undo, false);
            return false;
        }
        return true;
    }

    /**
     * @brief Authentic Windows NT Background Modified Page Writer (MiModifiedPageWriter):
     *        Drains dirty pages from the Modified Page List into HMB 2.0 (Tier 1/2/3 NVMe pagefile.hmb),
     *        places the cleaned physical frames onto the Standby Page List (0-I/O soft-fault cache!),
     *        and updates each owner's Transition PTE to PTE_TRANSITION | PTE_STANDBY_LIST.
     */
    uint32_t runModifiedPageWriter(
        uint32_t  maxPages,
        uint32_t& outMovedToStandby
    ) noexcept {
        outMovedToStandby = 0;
        auto& lists = BareMetalPageListStore::get();
        auto& hmb   = hmb_pagefile::HmbPagefileManager::get();
        uint32_t written = 0;
        uint32_t limit = (maxPages == 0u) ? static_cast<uint32_t>(BareMetalPageListStore::MAX_LIST_ENTRIES) : maxPages;

        while (written < limit) {
            NtPageListEntry ent{};
            if (!lists.popModifiedForWriter(ent)) break;

            uint64_t curPte = BareMetalPaging::getRawPte(ent.cr3Phys, ent.va);
            if ((curPte & PTE_PRESENT) != 0 ||
                (curPte & PTE_TRANSITION) == 0 ||
                (curPte & PTE_MODIFIED_LIST) == 0 ||
                (curPte & PTE_PHYS_MASK) != ent.phys) {
                continue; // Soft-faulted or unmapped concurrently
            }

            uint64_t slot = hmb.allocateSlot(hmb_pagefile::HmbTier::DirtyHeap);
            if (slot == UINT64_MAX) {
                // Re-enqueue back onto Modified List if pagefile saturated
                lists.enqueueModified(ent.cr3Phys, ent.va, ent.phys, ent.savedFlags);
                break;
            }
            if (!hmb.writePage(slot, reinterpret_cast<const void*>(ent.phys), hmb_pagefile::HmbTier::DirtyHeap)) {
                hmb.freeSlot(slot);
                lists.enqueueModified(ent.cr3Phys, ent.va, ent.phys, ent.savedFlags);
                break;
            }

            ent.hmbSlot = static_cast<uint32_t>(slot);
            uint64_t standbyPte = (ent.phys & PTE_PHYS_MASK) | ent.savedFlags | PTE_TRANSITION | PTE_STANDBY_LIST;
            if (!BareMetalPaging::setRawLeafPte(ent.cr3Phys, ent.va, standbyPte)) {
                hmb.freeSlot(slot);
                continue;
            }

            NtPageListEntry evicted{};
            bool hadEvicted = false;
            lists.pushStandby(ent, evicted, hadEvicted);
            if (hadEvicted) {
                // Repurpose oldest Standby frame -> switch its PTE to pure HMB Transition & release physical PFN!
                BareMetalPaging::setTransitionPte(evicted.cr3Phys, evicted.va, evicted.hmbSlot);
                BareMetalPfnAllocator::get().freePage(evicted.phys);
            }
            written++;
            outMovedToStandby++;
        }

        lists.recordWriterRun(written);
        return written;
    }

    /**
     * @brief Authentic Windows NT Working-Set Trimmer powered by HMB 2.0:
     *        Walks all unlocked private dynamic VAD pages in `cr3Phys`; when `toModifiedList == false`,
     *        pages them directly out through HMB 2.0; when `toModifiedList == true`, queues them on the
     *        NT Modified Page List for soft-fault reclaim or background MiModifiedPageWriter flushing.
     */
    uint32_t trimProcessWorkingSet(
        uint64_t cr3Phys,
        const BareMetalVadTable& vadTable,
        size_t maxPages = 256,
        bool toModifiedList = false
    ) noexcept {
        if (cr3Phys == 0 || maxPages == 0) return 0;
        uint32_t trimmed = 0;
        for (size_t i = 0; i < BareMetalVadTable::MAX_VADS && trimmed < maxPages; ++i) {
            const auto* vad = vadTable.getVad(i);
            if (!vad || !vad->inUse) continue;
            if (!vad->isDynamicPrivate || vad->isStack || vad->isSectionView || vad->isLargePage || vad->isHugePage1Gb) continue;
            for (uint64_t va = vad->startVa; va < vad->endVa && trimmed < maxPages; va += PAGE_SIZE_4KB) {
                bool ok = toModifiedList ? movePageToModifiedList(cr3Phys, va)
                                         : pageOutVirtualAddress(cr3Phys, va);
                if (ok) {
                    trimmed++;
                }
            }
        }
        __atomic_fetch_add(&m_telemetry.workingSetTrims, 1ULL, __ATOMIC_RELAXED);
        __atomic_fetch_add(&m_telemetry.pagesTrimmed, static_cast<uint64_t>(trimmed), __ATOMIC_RELAXED);
        return trimmed;
    }

    /**
     * @brief SMP-safe HMB 2.0 + NT Page-List Transition PTE (#PF) Fault-In Resolver (BSP & AP Cores 1..3!):
     *        - Soft-fault from Modified List (0 I/O, 0 copy!)
     *        - Soft-fault from Standby List (0 I/O Standby cache hit + redundant HMB slot reclaim!)
     *        - Hard-fault from HMB 2.0 Tier 1a/1b/2/3 (NVMe DMA pagefile.hmb)
     */
    PageFaultResult resolveTransitionPte(
        uint64_t cr3Phys,
        uint64_t faultPage,
        uint64_t rawPte,
        const BareMetalVad* vad,
        bool isWrite,
        bool isExec,
        bool fromAp
    ) noexcept {
        if ((rawPte & PTE_USER) == 0 ||
            (isWrite && (rawPte & PTE_WRITABLE) == 0 && (rawPte & PTE_COW) == 0) ||
            (isExec  && (rawPte & PTE_NO_EXECUTE) != 0)) {
            __atomic_fetch_add(&m_telemetry.accessViolations, 1ULL, __ATOMIC_RELAXED);
            return PageFaultResult::AccessViolation;
        }

        uint64_t pteFlags = rawPte & (PTE_WRITABLE | PTE_USER | PTE_NO_EXECUTE | PTE_COW);
        if (pteFlags == 0) {
            pteFlags = BareMetalPaging::win32ProtectToUserPteFlags(vad ? vad->protection : PAGE_READWRITE);
        }

        // Fast-path 1: 0-I/O Soft-Fault Reclaim from NT Modified Page List!
        if ((rawPte & PTE_MODIFIED_LIST) != 0ULL) {
            uint64_t phys = rawPte & PTE_PHYS_MASK;
            NtPageListEntry mle{};
            BareMetalPageListStore::get().reclaimModified(cr3Phys & PTE_PHYS_MASK, faultPage, mle, true);
            if (BareMetalPaging::mapVirtualPage(cr3Phys, faultPage, phys, pteFlags)) {
                __atomic_fetch_add(&m_telemetry.demandPagesResolved, 1ULL, __ATOMIC_RELAXED);
                __atomic_fetch_add(&m_telemetry.transitionFaults, 1ULL, __ATOMIC_RELAXED);
                if (fromAp) __atomic_fetch_add(&m_telemetry.apTransitionFaults, 1ULL, __ATOMIC_RELAXED);
                return PageFaultResult::ResolvedSilent;
            }
            __atomic_fetch_add(&m_telemetry.accessViolations, 1ULL, __ATOMIC_RELAXED);
            return PageFaultResult::AccessViolation;
        }

        // Fast-path 2: 0-I/O Soft-Fault Reclaim from NT Standby Page List (plus free redundant HMB slot)!
        if ((rawPte & PTE_STANDBY_LIST) != 0ULL) {
            uint64_t phys = rawPte & PTE_PHYS_MASK;
            NtPageListEntry sle{};
            if (BareMetalPageListStore::get().reclaimStandby(cr3Phys & PTE_PHYS_MASK, faultPage, sle, true)) {
                hmb_pagefile::HmbPagefileManager::get().freeSlot(sle.hmbSlot);
            }
            if (BareMetalPaging::mapVirtualPage(cr3Phys, faultPage, phys, pteFlags)) {
                __atomic_fetch_add(&m_telemetry.demandPagesResolved, 1ULL, __ATOMIC_RELAXED);
                __atomic_fetch_add(&m_telemetry.transitionFaults, 1ULL, __ATOMIC_RELAXED);
                if (fromAp) __atomic_fetch_add(&m_telemetry.apTransitionFaults, 1ULL, __ATOMIC_RELAXED);
                return PageFaultResult::ResolvedSilent;
            }
            __atomic_fetch_add(&m_telemetry.accessViolations, 1ULL, __ATOMIC_RELAXED);
            return PageFaultResult::AccessViolation;
        }

        // Path 3: HMB 2.0 Hard Transition Fault-In (Tier 1a/1b/2/3)
        uint32_t slotId = static_cast<uint32_t>((rawPte & PTE_SLOT_MASK) >> PTE_SLOT_SHIFT);
        uint64_t phys = BareMetalPfnAllocator::get().allocatePage();
        if (phys == 0) {
            __atomic_fetch_add(&m_telemetry.accessViolations, 1ULL, __ATOMIC_RELAXED);
            return PageFaultResult::AccessViolation;
        }
        auto& hmb = hmb_pagefile::HmbPagefileManager::get();
        if (!hmb.readPage(slotId, reinterpret_cast<void*>(phys))) {
            BareMetalPfnAllocator::get().freePage(phys);
            __atomic_fetch_add(&m_telemetry.accessViolations, 1ULL, __ATOMIC_RELAXED);
            return PageFaultResult::AccessViolation;
        }
        hmb.freeSlot(slotId);

        if (BareMetalPaging::mapVirtualPage(cr3Phys, faultPage, phys, pteFlags)) {
            __atomic_fetch_add(&m_telemetry.demandPagesResolved, 1ULL, __ATOMIC_RELAXED);
            __atomic_fetch_add(&m_telemetry.transitionFaults, 1ULL, __ATOMIC_RELAXED);
            if (fromAp) {
                __atomic_fetch_add(&m_telemetry.apTransitionFaults, 1ULL, __ATOMIC_RELAXED);
            }
            return PageFaultResult::ResolvedSilent;
        }
        BareMetalPfnAllocator::get().freePage(phys);
        __atomic_fetch_add(&m_telemetry.accessViolations, 1ULL, __ATOMIC_RELAXED);
        return PageFaultResult::AccessViolation;
    }

    void recordResetPages(uint64_t pages) noexcept {
        __atomic_fetch_add(&m_telemetry.resetPagesDiscarded, pages, __ATOMIC_RELAXED);
    }

    void recordFlushedSectionPages(uint64_t pages) noexcept {
        __atomic_fetch_add(&m_telemetry.flushedSectionPages, pages, __ATOMIC_RELAXED);
    }

    [[nodiscard]] hmb_pagefile::HmbPagefileManager& getPagefile() noexcept {
        return hmb_pagefile::HmbPagefileManager::get();
    }

    void setHeapPool(uint64_t baseVa, size_t size) noexcept {
        BareMetalVadTable::get().setHeapPool(baseVa, size);
    }

    [[nodiscard]] bool isInitialized() const noexcept { return m_initialized; }
    [[nodiscard]] const MmTelemetry& getTelemetry() const noexcept { return m_telemetry; }

    /**
     * @brief Authentic NT Ring-0 Hardware #PF Resolver (Milestone 34):
     *        Handles Hardware Copy-on-Write (PTE_COW), One-Shot PAGE_GUARD (PTE_GUARD),
     *        Lazy MEM_COMMIT Demand-Zero (PTE_DEMAND_ZERO), Automatic Stack Expansion &
     *        STATUS_STACK_OVERFLOW, and strict uncommitted MEM_RESERVE Access Violations.
     */
    PageFaultResult resolveHardwarePageFault(
        uint64_t faultVa,
        uint64_t errorCode,
        uint64_t faultRip,
        uint64_t /*faultRsp*/
    ) noexcept {
        m_telemetry.pageFaultCount++;
        m_telemetry.lastFaultVa  = faultVa;
        m_telemetry.lastFaultRip = faultRip;

        bool isPresent = (errorCode & 0x01ULL) != 0;
        bool isWrite   = (errorCode & 0x02ULL) != 0;
        bool isUser    = (errorCode & 0x04ULL) != 0;
        bool isExec    = (errorCode & 0x10ULL) != 0;

        if (faultVa < USER_SPACE_MIN || (isUser && faultVa >= 0xFFFF8000'00000000ULL)) {
            m_telemetry.accessViolations++;
            return PageFaultResult::AccessViolation;
        }

        uint64_t cr3 = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
#endif
        uint64_t cr3Phys = cr3 & PTE_PHYS_MASK;
        if (cr3Phys == 0) {
            m_telemetry.accessViolations++;
            return PageFaultResult::AccessViolation;
        }

        uint64_t faultPage = faultVa & ~PAGE_MASK_4KB;
        uint64_t rawPte    = BareMetalPaging::getRawPte(cr3Phys, faultPage);
        const auto* vad    = BareMetalVadTable::get().findVad(faultPage);

        // CASE A: Hardware Copy-on-Write (P=1, W=1, PTE_COW=1) -> split into private writable PFN!
        if (isPresent && isWrite && (rawPte & PTE_COW) != 0 && (rawPte & PTE_USER) != 0) {
            uint64_t oldPhys = rawPte & PTE_PHYS_MASK;
            uint64_t newPhys = BareMetalPfnAllocator::get().allocatePage();
            if (newPhys == 0) {
                m_telemetry.accessViolations++;
                return PageFaultResult::AccessViolation;
            }
            if (oldPhys != 0) {
                std::memcpy(reinterpret_cast<void*>(newPhys), reinterpret_cast<const void*>(oldPhys), PAGE_SIZE_4KB);
            }
            uint64_t newFlags = ((rawPte & ~PTE_PHYS_MASK) & ~(PTE_COW | PTE_SHARED_SECTION)) | PTE_PRESENT | PTE_WRITABLE;
            if (!BareMetalPaging::setRawLeafPte(cr3Phys, faultPage, (newPhys & PTE_PHYS_MASK) | newFlags)) {
                BareMetalPfnAllocator::get().freePage(newPhys);
                m_telemetry.accessViolations++;
                return PageFaultResult::AccessViolation;
            }
            m_telemetry.cowSplits++;
            return PageFaultResult::ResolvedSilent;
        }

        // CASE B: Hardware One-Shot PAGE_GUARD (P=0, PTE_GUARD=1)
        if (!isPresent && (rawPte & PTE_GUARD) != 0) {
            uint64_t phys = 0;
            bool allocatedNow = false;
            if ((rawPte & PTE_DEMAND_ZERO) != 0) {
                phys = BareMetalPfnAllocator::get().allocatePage();
                if (phys == 0) {
                    m_telemetry.accessViolations++;
                    return PageFaultResult::AccessViolation;
                }
                allocatedNow = true;
            } else {
                phys = rawPte & PTE_PHYS_MASK;
            }
            uint64_t clearedFlags = ((rawPte & ~PTE_PHYS_MASK) & ~(PTE_GUARD | PTE_DEMAND_ZERO)) | PTE_PRESENT;
            if (!BareMetalPaging::setRawLeafPte(cr3Phys, faultPage, (phys & PTE_PHYS_MASK) | clearedFlags)) {
                if (allocatedNow) BareMetalPfnAllocator::get().freePage(phys);
                m_telemetry.accessViolations++;
                return PageFaultResult::AccessViolation;
            }
            m_telemetry.guardViolations++;

            // Automatic NT Stack Guard Expansion: if this was the process stack's guard page, commit
            // silently and push the guard page down by 4 KiB (until hitting the hard bottom tripwire)!
            if (vad && vad->isStack && faultPage >= vad->startVa + PAGE_SIZE_4KB) {
                m_telemetry.stackExpansions++;
                uint64_t nextGuardVa = faultPage - PAGE_SIZE_4KB;
                if (nextGuardVa >= vad->startVa + PAGE_SIZE_4KB &&
                    BareMetalPaging::getRawPte(cr3Phys, nextGuardVa) == 0) {
                    uint64_t nextGuardPte = (BareMetalPaging::win32ProtectToUserPteFlags(PAGE_READWRITE | PAGE_GUARD) & ~PTE_PRESENT)
                                          | PTE_DEMAND_ZERO;
                    BareMetalPaging::setRawLeafPte(cr3Phys, nextGuardVa, nextGuardPte);
                }
                return PageFaultResult::ResolvedSilent;
            }
            return PageFaultResult::GuardPageViolation;
        }

        // CASE C: Lazy Two-Phase MEM_COMMIT Demand-Zero (P=0, PTE_DEMAND_ZERO=1)
        if (!isPresent && (rawPte & PTE_DEMAND_ZERO) != 0) {
            if ((rawPte & PTE_USER) == 0 ||
                (isWrite && (rawPte & PTE_WRITABLE) == 0 && (rawPte & PTE_COW) == 0) ||
                (isExec  && (rawPte & PTE_NO_EXECUTE) != 0)) {
                m_telemetry.accessViolations++;
                return PageFaultResult::AccessViolation;
            }
            uint64_t phys = BareMetalPfnAllocator::get().allocatePage();
            if (phys == 0) {
                m_telemetry.accessViolations++;
                return PageFaultResult::AccessViolation;
            }
            uint64_t liveFlags = ((rawPte & ~PTE_PHYS_MASK) & ~PTE_DEMAND_ZERO) | PTE_PRESENT;
            if (!BareMetalPaging::setRawLeafPte(cr3Phys, faultPage, (phys & PTE_PHYS_MASK) | liveFlags)) {
                BareMetalPfnAllocator::get().freePage(phys);
                m_telemetry.accessViolations++;
                return PageFaultResult::AccessViolation;
            }
            m_telemetry.demandPagesResolved++;
            return PageFaultResult::ResolvedSilent;
        }

        // CASE D: Stack VAD Reservation (P=0, rawPte == 0) -> auto-grow or STATUS_STACK_OVERFLOW!
        if (!isPresent && rawPte == 0 && vad && vad->isStack) {
            if (faultPage < vad->startVa + PAGE_SIZE_4KB) {
                // Bottommost 4 KiB page of stack reservation is the hard overflow tripwire!
                m_telemetry.accessViolations++;
                return PageFaultResult::StackOverflow;
            }
            uint64_t phys = BareMetalPfnAllocator::get().allocatePage();
            if (phys == 0) {
                m_telemetry.accessViolations++;
                return PageFaultResult::AccessViolation;
            }
            uint64_t stackFlags = BareMetalPaging::win32ProtectToUserPteFlags(PAGE_READWRITE);
            if (!BareMetalPaging::mapVirtualPage(cr3Phys, faultPage, phys, stackFlags)) {
                BareMetalPfnAllocator::get().freePage(phys);
                m_telemetry.accessViolations++;
                return PageFaultResult::AccessViolation;
            }
            m_telemetry.stackExpansions++;
            m_telemetry.demandPagesResolved++;
            return PageFaultResult::ResolvedSilent;
        }

        // CASE E: HMB 2.0 Transition PTE (P=0, PTE_TRANSITION=1)
        if (!isPresent && (rawPte & PTE_TRANSITION) != 0) {
            return resolveTransitionPte(cr3Phys, faultPage, rawPte, vad, isWrite, isExec, false);
        }

        // CASE F: Uncommitted MEM_RESERVE, RO write, NX fetch, PAGE_NOACCESS, or unmapped address -> Access Violation!
        m_telemetry.accessViolations++;
        return PageFaultResult::AccessViolation;
    }

    /**
     * @brief Core Dave Cutler Demand Paging Handler (Vector 0x0E / #PF).
     * Invoked directly from KiPageFaultStub.
     *
     * @param faultVa Linear virtual address from CR2.
     * @param errorCode Hardware error code pushed by CPU.
     * @param faultRip Instruction pointer that triggered fault.
     * @param faultRsp Stack pointer at fault time.
     * @return true if fault was resolved (re-execute via iretq); false if fatal (STATUS_ACCESS_VIOLATION).
     */
    bool handlePageFault(uint64_t faultVa, uint64_t errorCode, uint64_t faultRip, uint64_t faultRsp) noexcept {
        m_telemetry.pageFaultCount++;
        m_telemetry.lastFaultVa = faultVa;
        m_telemetry.lastFaultRip = faultRip;

        // Anti-spin guard: detect infinite page fault loops at the same instruction
        static uint64_t s_consecutiveFaults = 0;
        static uint64_t s_lastFaultVa = 0;
        static uint64_t s_lastFaultRip = 0;

        if (faultVa == s_lastFaultVa && faultRip == s_lastFaultRip) {
            s_consecutiveFaults++;
            if (s_consecutiveFaults > 3) {
                m_telemetry.accessViolations++;
                s_consecutiveFaults = 0;
                return false; // Break infinite loop, route to resilient exception / process cleanup
            }
        } else {
            s_consecutiveFaults = 1;
            s_lastFaultVa = faultVa;
            s_lastFaultRip = faultRip;
        }

        // Check for canonical NULL pointer trap (first 64KB)
        if (faultVa < USER_SPACE_MIN) {
            m_telemetry.accessViolations++;
            return false; // Fatal Access Violation
        }

        // Check if supervisor tried to access invalid memory or user tried to access kernel
        bool isUserMode = (errorCode & 0x04) != 0;
        if (faultVa >= 0xFFFF8000'00000000ULL && isUserMode) {
            m_telemetry.accessViolations++;
            return false; // Kernel space violation from Ring 3
        }

        // Fetch current CR3
        uint64_t cr3 = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
#endif
        uint64_t cr3Phys = cr3 & PTE_PHYS_MASK;
#if !defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0
        if (cr3Phys == 0) return false;
#endif

        // 1. Check if fault address falls inside a registered VAD
        const auto* vad = BareMetalVadTable::get().findVad(faultVa);
        if (vad) {
            bool isWrite = (errorCode & 0x02) != 0;
            bool isExec  = (errorCode & 0x10) != 0;
            bool allowsWrite = (vad->protection & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)) != 0;
            bool allowsExec  = (vad->protection & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE)) != 0;

            if (isWrite && !allowsWrite) {
                m_telemetry.accessViolations++;
                return false; // Fatal Access Violation: writing to read-only memory
            }
            if (isExec && !allowsExec) {
                m_telemetry.accessViolations++;
                return false; // Fatal Access Violation: executing non-executable page
            }

#if defined(__STDC_HOSTED__) && __STDC_HOSTED__ != 0
            if (cr3Phys == 0) {
                // In hosted unit test environment without hardware CR3, record resolution and succeed
                m_telemetry.demandPagesResolved++;
                return true;
            }
#endif

            uint64_t pteFlags = PTE_USER | PTE_PRESENT;
            if (allowsWrite) {
                pteFlags |= PTE_WRITABLE;
            }
            if (!allowsExec) {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
                uint32_t eferLo = 0, eferHi = 0;
                __asm__ __volatile__("rdmsr" : "=a"(eferLo), "=d"(eferHi) : "c"(0xC0000080));
                if (eferLo & (1u << 11)) {
                    pteFlags |= PTE_NO_EXECUTE;
                }
#endif
            }

            uint64_t phys = 0;
            if (errorCode & 0x01) {
                // Page was already present in page table, but lacked User (U/S=0) or Write (R/W=0) permissions.
                // Resolve existing backing physical address from page tables or identity map:
                phys = BareMetalPaging::getPhysicalAddress(cr3Phys, faultVa);
                if (phys == 0) {
                    phys = faultVa & PTE_PHYS_MASK;
                }
            } else {
                // Check if this is an HMB 2.0 Transition PTE (P=0, Transition=1, Slot!=0)
                uint64_t rawPte = BareMetalPaging::getRawPte(cr3Phys, faultVa);
                if (!(rawPte & PTE_PRESENT) && (rawPte & PTE_TRANSITION)) {
                    uint32_t slotId = static_cast<uint32_t>((rawPte & PTE_SLOT_MASK) >> PTE_SLOT_SHIFT);
                    phys = BareMetalPfnAllocator::get().allocatePage();
                    if (!phys) return false;

                    bool readOk = micant::km::hmb_pagefile::HmbPagefileManager::get().readPage(slotId, reinterpret_cast<void*>(phys));
                    if (!readOk) {
                        std::memset(reinterpret_cast<void*>(phys), 0, PAGE_SIZE_4KB);
                    }
                    micant::km::hmb_pagefile::HmbPagefileManager::get().freeSlot(slotId);
                } else {
                    // Demand-Zero Paging: Allocate physical page from PFN DB and map
                    phys = BareMetalPfnAllocator::get().allocatePage();
                    if (!phys) return false; // Out of memory
                }
            }

            bool mapped = BareMetalPaging::mapVirtualPage(cr3Phys, faultVa, phys, pteFlags);
            if (mapped) {
                m_telemetry.demandPagesResolved++;
                return true; // Successfully resolved! Instruction will re-execute smoothly!
            }
            return false;
        }

        // 2. Check for User Stack auto-growth (within 64KB beneath RSP or stack base)
        if (isUserMode && faultRsp > USER_SPACE_MIN) {
            // Windows NT allows stack growth down to the stack limit
            if (faultVa >= (faultRsp - 65536) && faultVa <= (faultRsp + 65536)) {
                uint64_t phys = BareMetalPfnAllocator::get().allocatePage();
                if (!phys) return false;

                bool mapped = BareMetalPaging::mapVirtualPage(
                    cr3Phys, faultVa, phys, PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_NO_EXECUTE
                );
                if (mapped) {
                    m_telemetry.stackExpansions++;
                    m_telemetry.demandPagesResolved++;
                    return true;
                }
            }
        }

        // Unregistered address: true STATUS_ACCESS_VIOLATION
        m_telemetry.accessViolations++;
        return false;
    }

    /**
     * @brief Handle NtAllocateVirtualMemory system call.
     */
    NtStatus allocateVirtualMemory(
        uint64_t& baseAddress,
        size_t size,
        uint32_t allocType,
        uint32_t protect,
        uint32_t preferredNode = 0xFFFFFFFFu
    ) noexcept {
        uint64_t cr3 = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
#endif
        uint64_t cr3Phys = cr3 & PTE_PHYS_MASK;
        NtStatus status = BareMetalVadTable::get().allocateVirtualMemory(
            cr3Phys, baseAddress, size, allocType, protect, preferredNode
        );
        if (NT_SUCCESS(status)) {
            if ((allocType & MEM_RESET) != 0u) {
                uint64_t pages = (size + PAGE_MASK_4KB) >> PAGE_SHIFT_4KB;
                recordResetPages(pages);
            } else {
                m_telemetry.syscallAllocCount++;
                m_telemetry.totalBytesAllocated += size;
            }
        }
        return status;
    }

    /**
     * @brief Handle NtFreeVirtualMemory system call.
     */
    NtStatus freeVirtualMemory(uint64_t baseAddress, size_t size, uint32_t freeType) noexcept {
        uint64_t cr3 = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
#endif
        uint64_t cr3Phys = cr3 & PTE_PHYS_MASK;
        NtStatus status = BareMetalVadTable::get().freeVirtualMemory(cr3Phys, baseAddress, size, freeType);
        if (NT_SUCCESS(status)) {
            m_telemetry.syscallFreeCount++;
        }
        return status;
    }

    /**
     * @brief Ring-0 NtProtectVirtualMemory (0x50) entry point operating on the caller's active CR3 & VAD table.
     */
    NtStatus protectVirtualMemory(
        uint64_t baseAddress,
        size_t size,
        uint32_t newProtect,
        uint32_t& outOldProtect
    ) noexcept {
        uint64_t cr3Phys = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3Phys));
        cr3Phys &= PTE_PHYS_MASK;
#endif
        return BareMetalVadTable::get().protectVirtualMemory(cr3Phys, baseAddress, size, newProtect, outOldProtect);
    }

    /**
     * @brief Dump Virtual Memory subsystem telemetry into a formatted buffer.
     */
    void dumpVmStatus(char* buf, size_t maxLen) const noexcept {
        if (!buf || maxLen == 0) return;
        buf[0] = '\0';

        auto copy = [](char* d, const char* s, size_t ml) {
            size_t i = 0;
            while (s[i] && i + 1 < ml) { d[i] = s[i]; ++i; }
            d[i] = '\0';
        };
        auto concat = [](char* d, const char* s, size_t ml) {
            size_t dl = 0; while (d[dl] && dl < ml) ++dl;
            size_t si = 0; while (s[si] && dl + 1 < ml) d[dl++] = s[si++];
            d[dl] = '\0';
        };
        auto concatDec = [&](char* d, uint64_t val, size_t ml) {
            char num[24]; int p = 0;
            if (val == 0) { num[p++] = '0'; }
            else {
                char rev[24]; int rp = 0;
                while (val > 0) { rev[rp++] = '0' + (val % 10); val /= 10; }
                while (rp > 0) { num[p++] = rev[--rp]; }
            }
            num[p] = '\0';
            concat(d, num, ml);
        };

        const auto& pfn = BareMetalPfnAllocator::get();
        copy(buf, "=======================================================\r\n", maxLen);
        concat(buf, "  MicaNT Cutler Edition - Memory Manager Subsystem (Mm)\r\n", maxLen);
        concat(buf, "=======================================================\r\n", maxLen);
        concat(buf, "Physical PFN Database (32,768 MB ECC DDR4-2400):\r\n", maxLen);
        concat(buf, "  Dedicated Pool:  256 MB (", maxLen);
        concatDec(buf, pfn.getTotalPages(), maxLen);
        concat(buf, " x 4KB Pages)\r\n", maxLen);
        concat(buf, "  Allocated Pages: ", maxLen);
        concatDec(buf, pfn.getAllocatedPages(), maxLen);
        concat(buf, " (", maxLen);
        concatDec(buf, (pfn.getAllocatedPages() * 4) / 1024, maxLen);
        concat(buf, " MB)\r\n  Free Pages:      ", maxLen);
        concatDec(buf, pfn.getFreePages(), maxLen);
        concat(buf, " (", maxLen);
        concatDec(buf, (pfn.getFreePages() * 4) / 1024, maxLen);
        concat(buf, " MB)\r\n\r\n", maxLen);

        concat(buf, "Demand Paging & Fault Telemetry:\r\n", maxLen);
        concat(buf, "  Total Page Faults:    ", maxLen);
        concatDec(buf, m_telemetry.pageFaultCount, maxLen);
        concat(buf, "\r\n  Demand Pages Mapped:  ", maxLen);
        concatDec(buf, m_telemetry.demandPagesResolved, maxLen);
        concat(buf, "\r\n  Stack Auto-Growths:   ", maxLen);
        concatDec(buf, m_telemetry.stackExpansions, maxLen);
        concat(buf, "\r\n  Access Violations:    ", maxLen);
        concatDec(buf, m_telemetry.accessViolations, maxLen);
        concat(buf, "\r\n  Active VAD Regions:   ", maxLen);
        concatDec(buf, BareMetalVadTable::get().getActiveVadCount(), maxLen);
        concat(buf, "\r\n  NtAllocate Calls:     ", maxLen);
        concatDec(buf, m_telemetry.syscallAllocCount, maxLen);
        concat(buf, " (", maxLen);
        concatDec(buf, m_telemetry.totalBytesAllocated, maxLen);
        concat(buf, " bytes)\r\n", maxLen);
    }
};

// ============================================================================
// 5. HMB 2.0 64-Bit Bit-Vector Ring-0 Kernel Pool Allocator
//    (ExAllocatePoolWithTag / ExAllocatePool2 / ExFreePool True O(1) Reclaim!)
//    3 Fixed-Stride HMB Slabs:
//      Slab 0 (Small):  512 x   64 B =  32 KiB (strideShift =  6, 8 x u64 bitmap)
//      Slab 1 (Medium): 128 x  512 B =  64 KiB (strideShift =  9, 2 x u64 bitmap)
//      Slab 2 (Large):   32 x 4096 B = 128 KiB (strideShift = 12, 1 x u64 bitmap)
// ============================================================================

class BareMetalHmbKernelPool {
public:
    static constexpr size_t SMALL_SLOTS   = 512;
    static constexpr size_t SMALL_STRIDE  = 64;
    static constexpr size_t MEDIUM_SLOTS  = 128;
    static constexpr size_t MEDIUM_STRIDE = 512;
    static constexpr size_t LARGE_SLOTS   = 32;
    static constexpr size_t LARGE_STRIDE  = 4096;
    static constexpr size_t TOTAL_SLOTS   = SMALL_SLOTS + MEDIUM_SLOTS + LARGE_SLOTS; // 672 static base slots
    static constexpr size_t MAX_DYN_SLABS = 128;     // Up to 128 dynamically PFN-backed expansion slab pages
    static constexpr size_t MAX_BIG_POOL  = 64;      // Up to 64 contiguous big-pool allocations (>4 KiB .. 2 MiB)
    static constexpr size_t MAX_BIG_BYTES = 2097152; // 2 MiB max single contiguous big-pool block

private:
    struct DynamicSlabPage {
        uint64_t physAddr{0};
        uint64_t bitmap{0};      // Up to 64 slots (64x64B, 8x512B, or 1x4096B)
        uint32_t stride{0};
        uint32_t maxSlots{0};
        uint32_t tag{0};
        bool     inUse{false};
    };

    struct BigPoolEntry {
        uint64_t physAddr{0};
        size_t   pageCount{0};
        size_t   byteSize{0};
        uint32_t tag{0};
        bool     inUse{false};
    };

    alignas(4096) uint8_t m_smallArena[SMALL_SLOTS * SMALL_STRIDE]{};
    alignas(4096) uint8_t m_mediumArena[MEDIUM_SLOTS * MEDIUM_STRIDE]{};
    alignas(4096) uint8_t m_largeArena[LARGE_SLOTS * LARGE_STRIDE]{};

    uint64_t m_smallBitmap[SMALL_SLOTS / 64]{};
    uint64_t m_mediumBitmap[MEDIUM_SLOTS / 64]{};
    uint64_t m_largeBitmap{0};

    uint32_t m_smallTags[SMALL_SLOTS]{};
    uint32_t m_mediumTags[MEDIUM_SLOTS]{};
    uint32_t m_largeTags[LARGE_SLOTS]{};

    DynamicSlabPage m_dynSlabs[MAX_DYN_SLABS]{};
    BigPoolEntry    m_bigPool[MAX_BIG_POOL]{};
    uint32_t m_dynPagesActive{0};
    uint32_t m_dynPagesPeak{0};
    uint64_t m_dynAllocs{0};
    uint64_t m_dynFrees{0};
    uint32_t m_bigActive{0};
    uint64_t m_bigAllocs{0};
    uint64_t m_bigFrees{0};
    uint64_t m_bigBytesInUse{0};

    uint64_t m_activeSlots{0};
    uint64_t m_totalAllocs{0};
    uint64_t m_totalFrees{0};
    uint64_t m_bytesInUse{0};
    // Milestone 138: Live Per-Tag Pool Usage Accounting Wired Directly Into Real Pool Alloc/Free!
    static constexpr size_t MAX_LIVE_POOL_TAGS = 64u;
    struct LivePoolTagEntry {
        bool     inUse{false};
        uint32_t tag{0};
        uint32_t allocs{0};
        uint32_t frees{0};
        uint64_t activeBytes{0};
    };
    LivePoolTagEntry  m_liveTagStats[MAX_LIVE_POOL_TAGS]{};
    uint32_t          m_liveTagCount{0};
    mutable volatile uint32_t m_lock{0};

    void recordLiveTagAllocLocked(uint32_t tag, uint64_t bytes) noexcept {
        if (tag == 0u) return;
        int freeIdx = -1;
        for (size_t i = 0u; i < MAX_LIVE_POOL_TAGS; ++i) {
            if (m_liveTagStats[i].inUse && m_liveTagStats[i].tag == tag) {
                m_liveTagStats[i].allocs++;
                m_liveTagStats[i].activeBytes += bytes;
                return;
            }
            if (!m_liveTagStats[i].inUse && freeIdx < 0) freeIdx = static_cast<int>(i);
        }
        if (freeIdx >= 0) {
            m_liveTagStats[freeIdx] = LivePoolTagEntry{ true, tag, 1u, 0u, bytes };
            m_liveTagCount++;
        }
    }

    void recordLiveTagFreeLocked(uint32_t tag, uint64_t bytes) noexcept {
        if (tag == 0u) return;
        for (size_t i = 0u; i < MAX_LIVE_POOL_TAGS; ++i) {
            if (m_liveTagStats[i].inUse && m_liveTagStats[i].tag == tag) {
                m_liveTagStats[i].frees++;
                m_liveTagStats[i].activeBytes = (m_liveTagStats[i].activeBytes >= bytes)
                                              ? (m_liveTagStats[i].activeBytes - bytes) : 0ULL;
                return;
            }
        }
    }

    uint64_t lockIrqSave() const noexcept {
        uint64_t flags = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
#endif
        while (__atomic_exchange_n(&m_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        return flags;
    }

    void unlockIrqRestore(uint64_t flags) const noexcept {
        __atomic_store_n(&m_lock, 0u, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (flags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#else
        (void)flags;
#endif
    }

    static int findFreeBit(uint64_t word) noexcept {
        uint64_t inv = ~word;
#if defined(__GNUC__) || defined(__clang__)
        return __builtin_ctzll(inv);
#else
        int b = 0;
        while ((inv & (1ULL << b)) == 0 && b < 64) ++b;
        return b;
#endif
    }

public:
    static BareMetalHmbKernelPool& get() noexcept {
        static BareMetalHmbKernelPool instance;
        return instance;
    }

    void reset() noexcept {
        uint64_t flags = lockIrqSave();
        std::memset(m_smallBitmap, 0, sizeof(m_smallBitmap));
        std::memset(m_mediumBitmap, 0, sizeof(m_mediumBitmap));
        m_largeBitmap = 0;
        std::memset(m_smallTags, 0, sizeof(m_smallTags));
        std::memset(m_mediumTags, 0, sizeof(m_mediumTags));
        std::memset(m_largeTags, 0, sizeof(m_largeTags));
        for (size_t i = 0; i < MAX_DYN_SLABS; ++i) m_dynSlabs[i] = DynamicSlabPage{};
        for (size_t i = 0; i < MAX_BIG_POOL; ++i)  m_bigPool[i]  = BigPoolEntry{};
        m_dynPagesActive = 0;
        m_dynPagesPeak   = 0;
        m_dynAllocs      = 0;
        m_dynFrees       = 0;
        m_bigActive      = 0;
        m_bigAllocs      = 0;
        m_bigFrees       = 0;
        m_bigBytesInUse  = 0;
        m_activeSlots = 0;
        m_totalAllocs = 0;
        m_totalFrees  = 0;
        m_bytesInUse  = 0;
        for (size_t i = 0u; i < MAX_LIVE_POOL_TAGS; ++i) m_liveTagStats[i] = LivePoolTagEntry{};
        m_liveTagCount = 0;
        unlockIrqRestore(flags);
    }

    [[nodiscard]] void* allocate(size_t bytes, uint32_t tag) noexcept {
        if (bytes == 0 || bytes > MAX_BIG_BYTES) return nullptr;

        // Big-Pool Path (> 4 KiB .. 2 MiB): physically contiguous PFN run with zero-leak reclaim!
        if (bytes > LARGE_STRIDE) {
            size_t pageCount = (bytes + PAGE_MASK_4KB) >> PAGE_SHIFT_4KB;
            uint64_t phys = BareMetalPfnAllocator::get().allocateContiguousPages(pageCount);
            if (!phys) return nullptr;
            std::memset(reinterpret_cast<void*>(phys), 0, pageCount * PAGE_SIZE_4KB);
            uint64_t flags = lockIrqSave();
            bool recorded = false;
            for (size_t i = 0; i < MAX_BIG_POOL; ++i) {
                if (!m_bigPool[i].inUse) {
                    m_bigPool[i] = BigPoolEntry{ phys, pageCount, pageCount * PAGE_SIZE_4KB, tag, true };
                    m_bigActive++;
                    m_bigAllocs++;
                    m_bigBytesInUse += m_bigPool[i].byteSize;
                    m_activeSlots++;
                    m_totalAllocs++;
                    m_bytesInUse += m_bigPool[i].byteSize;
                    recordLiveTagAllocLocked(tag, m_bigPool[i].byteSize);
                    recorded = true;
                    break;
                }
            }
            unlockIrqRestore(flags);
            if (!recorded) {
                BareMetalPfnAllocator::get().freeContiguousPages(phys, pageCount);
                return nullptr;
            }
            return reinterpret_cast<void*>(phys);
        }

        uint64_t flags = lockIrqSave();
        void* ptr = nullptr;
        size_t stride = 0;

        if (bytes <= SMALL_STRIDE) {
            for (size_t w = 0; w < (SMALL_SLOTS / 64); ++w) {
                if (m_smallBitmap[w] != 0xFFFFFFFFFFFFFFFFULL) {
                    int b = findFreeBit(m_smallBitmap[w]);
                    size_t idx = (w << 6) + static_cast<size_t>(b);
                    m_smallBitmap[w] |= (1ULL << b);
                    m_smallTags[idx] = tag;
                    ptr = m_smallArena + (idx << 6);
                    stride = SMALL_STRIDE;
                    break;
                }
            }
        }
        if (!ptr && bytes <= MEDIUM_STRIDE) {
            for (size_t w = 0; w < (MEDIUM_SLOTS / 64); ++w) {
                if (m_mediumBitmap[w] != 0xFFFFFFFFFFFFFFFFULL) {
                    int b = findFreeBit(m_mediumBitmap[w]);
                    size_t idx = (w << 6) + static_cast<size_t>(b);
                    m_mediumBitmap[w] |= (1ULL << b);
                    m_mediumTags[idx] = tag;
                    ptr = m_mediumArena + (idx << 9);
                    stride = MEDIUM_STRIDE;
                    break;
                }
            }
        }
        if (!ptr && bytes <= LARGE_STRIDE) {
            uint64_t mask = (1ULL << LARGE_SLOTS) - 1ULL;
            if ((m_largeBitmap & mask) != mask) {
                int b = findFreeBit(m_largeBitmap | ~mask);
                if (b < static_cast<int>(LARGE_SLOTS)) {
                    size_t idx = static_cast<size_t>(b);
                    m_largeBitmap |= (1ULL << b);
                    m_largeTags[idx] = tag;
                    ptr = m_largeArena + (idx << 12);
                    stride = LARGE_STRIDE;
                }
            }
        }

        // Dynamic PFN Slab Expansion: when static slabs saturate, serve from or grow PFN-backed slab pages!
        uint32_t targetStride = (bytes <= SMALL_STRIDE) ? static_cast<uint32_t>(SMALL_STRIDE)
                              : (bytes <= MEDIUM_STRIDE) ? static_cast<uint32_t>(MEDIUM_STRIDE)
                              : static_cast<uint32_t>(LARGE_STRIDE);
        uint32_t targetMaxSlots = static_cast<uint32_t>(PAGE_SIZE_4KB / targetStride);
        if (!ptr) {
            for (size_t i = 0; i < MAX_DYN_SLABS; ++i) {
                if (m_dynSlabs[i].inUse && m_dynSlabs[i].stride == targetStride) {
                    uint64_t fullMask = (m_dynSlabs[i].maxSlots >= 64u)
                                      ? 0xFFFFFFFFFFFFFFFFULL
                                      : ((1ULL << m_dynSlabs[i].maxSlots) - 1ULL);
                    if ((m_dynSlabs[i].bitmap & fullMask) != fullMask) {
                        int b = findFreeBit(m_dynSlabs[i].bitmap | ~fullMask);
                        if (b < static_cast<int>(m_dynSlabs[i].maxSlots)) {
                            m_dynSlabs[i].bitmap |= (1ULL << b);
                            ptr = reinterpret_cast<uint8_t*>(m_dynSlabs[i].physAddr) + (static_cast<size_t>(b) * targetStride);
                            stride = targetStride;
                            m_dynAllocs++;
                            break;
                        }
                    }
                }
            }
        }

        if (ptr) {
            m_activeSlots++;
            m_totalAllocs++;
            m_bytesInUse += stride;
            recordLiveTagAllocLocked(tag, stride);
            unlockIrqRestore(flags);
            std::memset(ptr, 0, stride);
            return ptr;
        }
        unlockIrqRestore(flags);

        // Allocate a brand-new 4 KiB PFN dynamic slab page outside m_lock (strict acyclic lock order!)
        uint64_t newSlabPhys = BareMetalPfnAllocator::get().allocatePage();
        if (!newSlabPhys) return nullptr;

        flags = lockIrqSave();
        for (size_t i = 0; i < MAX_DYN_SLABS; ++i) {
            if (!m_dynSlabs[i].inUse) {
                m_dynSlabs[i] = DynamicSlabPage{ newSlabPhys, 1ULL, targetStride, targetMaxSlots, tag, true };
                m_dynPagesActive++;
                if (m_dynPagesActive > m_dynPagesPeak) m_dynPagesPeak = m_dynPagesActive;
                m_dynAllocs++;
                m_activeSlots++;
                m_totalAllocs++;
                m_bytesInUse += targetStride;
                recordLiveTagAllocLocked(tag, targetStride);
                ptr = reinterpret_cast<void*>(newSlabPhys);
                break;
            }
        }
        unlockIrqRestore(flags);
        if (!ptr) {
            BareMetalPfnAllocator::get().freePage(newSlabPhys);
            return nullptr;
        }
        return ptr;
    }

    bool free(void* ptr) noexcept {
        if (!ptr) return false;
        uintptr_t addr = reinterpret_cast<uintptr_t>(ptr);
        uint64_t flags = lockIrqSave();
        bool freed = false;
        uint64_t slabPhysToFree = 0;
        uint64_t bigPhysToFree = 0;
        size_t   bigPagesToFree = 0;

        uintptr_t sBase = reinterpret_cast<uintptr_t>(m_smallArena);
        uintptr_t mBase = reinterpret_cast<uintptr_t>(m_mediumArena);
        uintptr_t lBase = reinterpret_cast<uintptr_t>(m_largeArena);

        if (addr >= sBase && addr < sBase + sizeof(m_smallArena) && ((addr - sBase) & (SMALL_STRIDE - 1)) == 0) {
            size_t idx = (addr - sBase) >> 6;
            size_t w = idx >> 6;
            int b = static_cast<int>(idx & 63u);
            if (m_smallBitmap[w] & (1ULL << b)) {
                m_smallBitmap[w] &= ~(1ULL << b);
                uint32_t oldTag = m_smallTags[idx];
                m_smallTags[idx] = 0;
                recordLiveTagFreeLocked(oldTag, SMALL_STRIDE);
                if (m_activeSlots > 0) m_activeSlots--;
                if (m_bytesInUse >= SMALL_STRIDE) m_bytesInUse -= SMALL_STRIDE;
                m_totalFrees++;
                freed = true;
            }
        } else if (addr >= mBase && addr < mBase + sizeof(m_mediumArena) && ((addr - mBase) & (MEDIUM_STRIDE - 1)) == 0) {
            size_t idx = (addr - mBase) >> 9;
            size_t w = idx >> 6;
            int b = static_cast<int>(idx & 63u);
            if (m_mediumBitmap[w] & (1ULL << b)) {
                m_mediumBitmap[w] &= ~(1ULL << b);
                uint32_t oldTag = m_mediumTags[idx];
                m_mediumTags[idx] = 0;
                recordLiveTagFreeLocked(oldTag, MEDIUM_STRIDE);
                if (m_activeSlots > 0) m_activeSlots--;
                if (m_bytesInUse >= MEDIUM_STRIDE) m_bytesInUse -= MEDIUM_STRIDE;
                m_totalFrees++;
                freed = true;
            }
        } else if (addr >= lBase && addr < lBase + sizeof(m_largeArena) && ((addr - lBase) & (LARGE_STRIDE - 1)) == 0) {
            size_t idx = (addr - lBase) >> 12;
            if (idx < LARGE_SLOTS && (m_largeBitmap & (1ULL << idx))) {
                m_largeBitmap &= ~(1ULL << idx);
                uint32_t oldTag = m_largeTags[idx];
                m_largeTags[idx] = 0;
                recordLiveTagFreeLocked(oldTag, LARGE_STRIDE);
                if (m_activeSlots > 0) m_activeSlots--;
                if (m_bytesInUse >= LARGE_STRIDE) m_bytesInUse -= LARGE_STRIDE;
                m_totalFrees++;
                freed = true;
            }
        } else {
            // Check Dynamic Expansion Slab Pages (instant PFN reclaim when slab empties!)
            for (size_t i = 0; i < MAX_DYN_SLABS; ++i) {
                if (m_dynSlabs[i].inUse &&
                    addr >= m_dynSlabs[i].physAddr &&
                    addr < m_dynSlabs[i].physAddr + PAGE_SIZE_4KB) {
                    uint64_t off = addr - m_dynSlabs[i].physAddr;
                    if (m_dynSlabs[i].stride > 0 && (off % m_dynSlabs[i].stride) == 0) {
                        uint32_t b = static_cast<uint32_t>(off / m_dynSlabs[i].stride);
                        if (b < m_dynSlabs[i].maxSlots && (m_dynSlabs[i].bitmap & (1ULL << b))) {
                            m_dynSlabs[i].bitmap &= ~(1ULL << b);
                            recordLiveTagFreeLocked(m_dynSlabs[i].tag, m_dynSlabs[i].stride);
                            m_dynFrees++;
                            if (m_activeSlots > 0) m_activeSlots--;
                            if (m_bytesInUse >= m_dynSlabs[i].stride) m_bytesInUse -= m_dynSlabs[i].stride;
                            m_totalFrees++;
                            if (m_dynSlabs[i].bitmap == 0ULL) {
                                slabPhysToFree = m_dynSlabs[i].physAddr;
                                m_dynSlabs[i] = DynamicSlabPage{};
                                if (m_dynPagesActive > 0) m_dynPagesActive--;
                            }
                            freed = true;
                            break;
                        }
                    }
                }
            }
            // Check Big-Pool Contiguous Allocations (> 4 KiB)
            if (!freed) {
                for (size_t i = 0; i < MAX_BIG_POOL; ++i) {
                    if (m_bigPool[i].inUse && m_bigPool[i].physAddr == addr) {
                        bigPhysToFree  = m_bigPool[i].physAddr;
                        bigPagesToFree = m_bigPool[i].pageCount;
                        size_t bs      = m_bigPool[i].byteSize;
                        uint32_t oldTag = m_bigPool[i].tag;
                        m_bigPool[i]   = BigPoolEntry{};
                        recordLiveTagFreeLocked(oldTag, bs);
                        if (m_bigActive > 0) m_bigActive--;
                        m_bigFrees++;
                        if (m_bigBytesInUse >= bs) m_bigBytesInUse -= bs;
                        if (m_activeSlots > 0) m_activeSlots--;
                        if (m_bytesInUse >= bs) m_bytesInUse -= bs;
                        m_totalFrees++;
                        freed = true;
                        break;
                    }
                }
            }
        }
        unlockIrqRestore(flags);

        if (slabPhysToFree != 0) {
            BareMetalPfnAllocator::get().freePage(slabPhysToFree);
        }
        if (bigPhysToFree != 0 && bigPagesToFree > 0) {
            BareMetalPfnAllocator::get().freeContiguousPages(bigPhysToFree, bigPagesToFree);
        }
        return freed;
    }

    [[nodiscard]] size_t queryBlockSize(const void* ptr) const noexcept {
        if (!ptr) return 0u;
        uintptr_t addr = reinterpret_cast<uintptr_t>(ptr);
        uint64_t flags = lockIrqSave();
        size_t outSz = 0u;
        uintptr_t sBase = reinterpret_cast<uintptr_t>(m_smallArena);
        uintptr_t mBase = reinterpret_cast<uintptr_t>(m_mediumArena);
        uintptr_t lBase = reinterpret_cast<uintptr_t>(m_largeArena);
        if (addr >= sBase && addr < sBase + sizeof(m_smallArena) && ((addr - sBase) & (SMALL_STRIDE - 1)) == 0) {
            outSz = SMALL_STRIDE;
        } else if (addr >= mBase && addr < mBase + sizeof(m_mediumArena) && ((addr - mBase) & (MEDIUM_STRIDE - 1)) == 0) {
            outSz = MEDIUM_STRIDE;
        } else if (addr >= lBase && addr < lBase + sizeof(m_largeArena) && ((addr - lBase) & (LARGE_STRIDE - 1)) == 0) {
            outSz = LARGE_STRIDE;
        } else {
            for (size_t i = 0; i < MAX_DYN_SLABS; ++i) {
                if (m_dynSlabs[i].inUse && addr >= m_dynSlabs[i].physAddr && addr < m_dynSlabs[i].physAddr + PAGE_SIZE_4KB) {
                    outSz = m_dynSlabs[i].stride;
                    break;
                }
            }
            if (outSz == 0u) {
                for (size_t i = 0; i < MAX_BIG_POOL; ++i) {
                    if (m_bigPool[i].inUse && m_bigPool[i].physAddr == addr) {
                        outSz = m_bigPool[i].byteSize;
                        break;
                    }
                }
            }
        }
        unlockIrqRestore(flags);
        return outSz;
    }

    [[nodiscard]] uint64_t getTotalSlots() const noexcept { return TOTAL_SLOTS; }
    [[nodiscard]] uint64_t getActiveSlots() const noexcept { return m_activeSlots; }
    [[nodiscard]] uint64_t getTotalAllocs() const noexcept { return m_totalAllocs; }
    [[nodiscard]] uint64_t getTotalFrees() const noexcept { return m_totalFrees; }
    [[nodiscard]] uint64_t getBytesInUse() const noexcept { return m_bytesInUse; }
    [[nodiscard]] uint32_t getDynamicPagesActive() const noexcept { return m_dynPagesActive; }
    [[nodiscard]] uint32_t getDynamicPagesPeak() const noexcept { return m_dynPagesPeak; }
    [[nodiscard]] uint64_t getDynamicAllocs() const noexcept { return m_dynAllocs; }
    [[nodiscard]] uint64_t getDynamicFrees() const noexcept { return m_dynFrees; }
    [[nodiscard]] uint32_t getBigPoolActive() const noexcept { return m_bigActive; }
    [[nodiscard]] uint64_t getBigPoolAllocs() const noexcept { return m_bigAllocs; }
    [[nodiscard]] uint64_t getBigPoolFrees() const noexcept { return m_bigFrees; }
    [[nodiscard]] uint64_t getBigPoolBytesInUse() const noexcept { return m_bigBytesInUse; }
    [[nodiscard]] uint32_t getLivePoolTagCount() const noexcept  { return m_liveTagCount; }

    bool queryLivePoolTag(uint32_t tag, uint32_t& outAllocs, uint32_t& outFrees, uint64_t& outActiveBytes) const noexcept {
        outAllocs = 0u; outFrees = 0u; outActiveBytes = 0ULL;
        uint64_t flags = lockIrqSave();
        bool found = false;
        for (size_t i = 0u; i < MAX_LIVE_POOL_TAGS; ++i) {
            if (m_liveTagStats[i].inUse && m_liveTagStats[i].tag == tag) {
                outAllocs      = m_liveTagStats[i].allocs;
                outFrees       = m_liveTagStats[i].frees;
                outActiveBytes = m_liveTagStats[i].activeBytes;
                found = true;
                break;
            }
        }
        unlockIrqRestore(flags);
        return found;
    }
};

} // namespace micant::km::mm_baremetal
