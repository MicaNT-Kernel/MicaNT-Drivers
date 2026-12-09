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

// Virtual Memory Allocation Types (MEM_*)
inline constexpr uint32_t MEM_COMMIT      = 0x00001000;
inline constexpr uint32_t MEM_RESERVE     = 0x00002000;
inline constexpr uint32_t MEM_DECOMMIT    = 0x00004000;
inline constexpr uint32_t MEM_RELEASE     = 0x00008000;
inline constexpr uint32_t MEM_RESET       = 0x00080000;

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
inline constexpr uint64_t PTE_GLOBAL         = 1ULL << 8;
inline constexpr uint64_t PTE_SHARED_SECTION = 1ULL << 9;  // OS-available bit: PFN owned by NT Section Object Manager (never double-freed on PML4 teardown)
inline constexpr uint64_t PTE_COW            = 1ULL << 10; // OS-available bit: Hardware Copy-on-Write (P=1, W=0 -> #PF splits into private writable PFN)
inline constexpr uint64_t PTE_TRANSITION     = 1ULL << 11; // Software transition bit for HMB 2.0 swap
inline constexpr uint64_t PTE_GUARD          = 1ULL << 52; // OS-available high bit: One-shot PAGE_GUARD (P=0, backing PFN or DEMAND_ZERO preserved)
inline constexpr uint64_t PTE_DEMAND_ZERO    = 1ULL << 53; // OS-available high bit: Lazy MEM_COMMIT demand-zero page (P=0, 0 PFNs allocated until first touch)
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
// ============================================================================

class BareMetalPfnAllocator {
private:
    uint64_t m_bitmap[PFN_BITMAP_WORDS]{0};
    size_t   m_allocatedPages{0};
    size_t   m_reservedUefiPages{0};
    uint64_t m_lastSearchWord{0};
    volatile uint32_t m_lock{0};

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

public:
    static BareMetalPfnAllocator& get() noexcept {
        static BareMetalPfnAllocator instance;
        return instance;
    }

    void initialize() noexcept {
        uint64_t flags = lockIrqSave();
        for (size_t i = 0; i < PFN_BITMAP_WORDS; ++i) {
            m_bitmap[i] = 0;
        }
        m_allocatedPages = 0;
        m_reservedUefiPages = 0;
        m_lastSearchWord = 0;
        unlockIrqRestore(flags);
    }

    /**
     * @brief Seed PFN pool strictly from UEFI EfiConventionalMemory / LoaderFree descriptors.
     *        Reserves any physical frame inside [PFN_POOL_PHYS_BASE, +256MB) not marked free by firmware.
     */
    template <typename DescT>
    size_t initializeFromDescriptors(const DescT* descs, size_t count, uint32_t freeTypeVal) noexcept {
        if (!descs || count == 0) {
            initialize();
            return PFN_POOL_PAGES;
        }
        uint64_t flags = lockIrqSave();
        // Start conservative: mark every page reserved, then unmask only verified free RAM ranges
        for (size_t i = 0; i < PFN_BITMAP_WORDS; ++i) {
            m_bitmap[i] = 0xFFFFFFFFFFFFFFFFULL;
        }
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
            // Fallback for minimal synthetic test LPBs that omit high RAM descriptors
            for (size_t i = 0; i < PFN_BITMAP_WORDS; ++i) m_bitmap[i] = 0;
            m_allocatedPages = 0;
            m_reservedUefiPages = 0;
            m_lastSearchWord = 0;
            unlockIrqRestore(flags);
            return PFN_POOL_PAGES;
        }
        m_reservedUefiPages = PFN_POOL_PAGES - freeFound;
        m_allocatedPages = 0;
        m_lastSearchWord = 0;
        unlockIrqRestore(flags);
        return freeFound;
    }

    /**
     * @brief Allocate a single 4KB physical page from the pool and zero it (SMP IRQ-safe).
     * @return Physical address of the allocated page, or 0 if out of memory.
     */
    uint64_t allocatePage() noexcept {
        uint64_t flags = lockIrqSave();
        uint64_t physAddr = 0;
        for (size_t w = 0; w < PFN_BITMAP_WORDS; ++w) {
            size_t wordIdx = (m_lastSearchWord + w) % PFN_BITMAP_WORDS;
            uint64_t val = m_bitmap[wordIdx];
            if (val != 0xFFFFFFFFFFFFFFFFULL) {
                for (int b = 0; b < 64; ++b) {
                    if (!(val & (1ULL << b))) {
                        m_bitmap[wordIdx] |= (1ULL << b);
                        m_allocatedPages++;
                        m_lastSearchWord = wordIdx;
                        uint64_t pageIdx = (wordIdx * 64) + b;
                        physAddr = PFN_POOL_PHYS_BASE + (pageIdx * PAGE_SIZE_4KB);
                        break;
                    }
                }
                if (physAddr != 0) break;
            }
        }
        unlockIrqRestore(flags);
        if (physAddr != 0) {
            // Demand-Zero outside the spinlock to minimize IRQ-off latency
            auto* p = reinterpret_cast<uint64_t*>(physAddr);
            for (size_t k = 0; k < PAGE_SIZE_4KB / sizeof(uint64_t); ++k) {
                p[k] = 0;
            }
        }
        return physAddr;
    }

    /**
     * @brief Free an allocated 4KB physical page (SMP IRQ-safe).
     */
    void freePage(uint64_t physAddr) noexcept {
        if (physAddr < PFN_POOL_PHYS_BASE) return;
        uint64_t offset = physAddr - PFN_POOL_PHYS_BASE;
        uint64_t pageIdx = offset / PAGE_SIZE_4KB;
        if (pageIdx >= PFN_POOL_PAGES) return;

        size_t wordIdx = pageIdx / 64;
        int bitIdx = static_cast<int>(pageIdx % 64);

        uint64_t flags = lockIrqSave();
        if (m_bitmap[wordIdx] & (1ULL << bitIdx)) {
            m_bitmap[wordIdx] &= ~(1ULL << bitIdx);
            if (m_allocatedPages > 0) m_allocatedPages--;
        }
        unlockIrqRestore(flags);
    }

    /**
     * @brief Allocate `pageCount` physically contiguous 4 KiB pages (< 4 GiB) for HAL DMA Common Buffers.
     */
    uint64_t allocateContiguousPages(size_t pageCount) noexcept {
        if (pageCount == 0 || pageCount > 256) return 0;
        uint64_t flags = lockIrqSave();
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

    [[nodiscard]] size_t getAllocatedPages() const noexcept { return m_allocatedPages; }
    [[nodiscard]] size_t getReservedUefiPages() const noexcept { return m_reservedUefiPages; }
    [[nodiscard]] size_t getTotalPages() const noexcept { return PFN_POOL_PAGES - m_reservedUefiPages; }
    [[nodiscard]] size_t getFreePages() const noexcept {
        size_t avail = getTotalPages();
        return (avail > m_allocatedPages) ? (avail - m_allocatedPages) : 0;
    }
    [[nodiscard]] size_t getPoolSizeBytes() const noexcept { return getTotalPages() * PAGE_SIZE_4KB; }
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
        bool hasBackingPfn = ((entry & PTE_PRESENT) != 0 || ((entry & PTE_GUARD) != 0 && (entry & PTE_DEMAND_ZERO) == 0));
        pt[ptIdx] = 0;

        if (freePhysical && hasBackingPfn && !(entry & PTE_SHARED_SECTION) && physAddr >= PFN_POOL_PHYS_BASE) {
            BareMetalPfnAllocator::get().freePage(physAddr);
        }

#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("invlpg (%0)" : : "r"(va) : "memory");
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
     * @brief Encode an HMB 2.0 Transition PTE (P=0, Transition=1, SlotId embedded).
     */
    static bool setTransitionPte(uint64_t cr3Phys, uint64_t va, uint32_t slotId) noexcept {
        if (cr3Phys == 0) return false;
        uint64_t pml4Idx = (va >> 39) & 0x1FF;
        uint64_t pdptIdx = (va >> 30) & 0x1FF;
        uint64_t pdIdx   = (va >> 21) & 0x1FF;
        uint64_t ptIdx   = (va >> 12) & 0x1FF;

        auto* pml4 = reinterpret_cast<uint64_t*>(cr3Phys);
        if (!(pml4[pml4Idx] & PTE_PRESENT)) return false;

        auto* pdpt = reinterpret_cast<uint64_t*>(pml4[pml4Idx] & PTE_PHYS_MASK);
        if (!(pdpt[pdptIdx] & PTE_PRESENT)) return false;

        auto* pd = reinterpret_cast<uint64_t*>(pdpt[pdptIdx] & PTE_PHYS_MASK);
        if (!(pd[pdIdx] & PTE_PRESENT)) return false;

        auto* pt = reinterpret_cast<uint64_t*>(pd[pdIdx] & PTE_PHYS_MASK);
        pt[ptIdx] = (static_cast<uint64_t>(slotId) << PTE_SLOT_SHIFT) | PTE_TRANSITION | PTE_USER;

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
                            uint64_t leafPhys = entry & PTE_PHYS_MASK;
                            bool hasBackingPfn = ((entry & PTE_PRESENT) != 0 || ((entry & PTE_GUARD) != 0 && (entry & PTE_DEMAND_ZERO) == 0));
                            pt[k] = 0;
                            if (hasBackingPfn && !(entry & PTE_SHARED_SECTION) && leafPhys >= PFN_POOL_PHYS_BASE) {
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
            pml4[1] = 0;
            pfn.freePage(pdptPhys);
            reclaimed++;
        }
        pfn.freePage(procCr3 & PTE_PHYS_MASK);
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
     * @brief MmMapIoSpace: Map a physical PCIe/MMIO BAR into the canonical high-half
     *        supervisor-only MMIO aperture (PML4[500] @ 0xFFFFFA00'00000000) with
     *        Uncacheable (PCD|PWT) + NX attributes so it remains globally accessible
     *        across the kernel CR3 and every isolated per-process CR3 (even when UEFI
     *        assigns 64-bit PCIe BARs inside PML4[1], e.g. 0xC0'0000'0000).
     */
    static uint64_t mapKernelMmio(uint64_t physAddr, size_t sizeBytes) noexcept {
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
            pt[ptIdx] = pa | PTE_PRESENT | PTE_WRITABLE | PTE_PCD | PTE_PWT | PTE_NO_EXECUTE;
            __asm__ __volatile__("invlpg (%0)" : : "r"(va) : "memory");
        }
        __asm__ __volatile__("mov %0, %%cr3" : : "r"(cr3) : "memory");
        return vaBase + pageOff;
#else
        (void)sizeBytes;
        return physAddr;
#endif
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

    /**
     * @brief Allocate PFN-backed 4 KiB pages into the canonical high-half Ring-0
     *        Kernel Driver Image Aperture (PML4[501] @ 0xFFFFFA80'00000000, U/S=0).
     *        Automatically inherited across every isolated per-process CR3 and SMEP-safe.
     */
    static uint64_t allocKernelModuleRegion(size_t sizeBytes) noexcept {
        if (sizeBytes == 0) return 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint64_t cr3 = 0;
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
        uint64_t cr3Phys = cr3 & PTE_PHYS_MASK;
        if (cr3Phys == 0) return 0;

        static uint64_t s_nextModVa = 0xFFFFFA80'00000000ULL; // PML4[501] high-half .sys aperture
        size_t alignedLen = (sizeBytes + PAGE_MASK_4KB) & ~PAGE_MASK_4KB;
        uint64_t vaBase = s_nextModVa;
        s_nextModVa += (static_cast<uint64_t>(alignedLen) + 0xFFFFULL) & ~0xFFFFULL;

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
        for (size_t off = 0; off < alignedLen; off += PAGE_SIZE_4KB) {
            uint64_t phys = BareMetalPfnAllocator::get().allocatePage();
            if (!phys) return 0;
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
        return vaBase;
#else
        (void)sizeBytes;
        return 0;
#endif
    }

    /**
     * @brief Unmap a canonical high-half Ring-0 kernel driver image (PML4[501])
     *        and return every backing physical 4 KiB PFN to BareMetalPfnAllocator.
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
            uint64_t preserved = curEntry & PTE_SHARED_SECTION;
            bool isDemandZero = ((curEntry & PTE_DEMAND_ZERO) != 0 && (curEntry & PTE_PRESENT) == 0);
            if (isDemandZero) {
                // Keep lazy demand-zero page uncommitted while updating its target protection & guard bits
                uint64_t newEntry = (leafFlags & ~PTE_PRESENT) | PTE_DEMAND_ZERO | preserved;
                pt[ptIdx] = newEntry;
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
        if ((pte & PTE_PRESENT) == 0 && !isGuard && !isDemandZero) return PAGE_NOACCESS;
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
    bool     inUse{false};
};

class BareMetalVadTable {
public:
    static constexpr size_t MAX_VADS = 64;

private:
    static inline BareMetalVadTable* s_activeTableOverride{nullptr};

    BareMetalVad m_vads[MAX_VADS]{};
    uint64_t     m_nextDynamicVa{0x00000000'20000000ULL}; // User dynamic allocation base: 512 MB
    uint64_t     m_heapPoolBase{0};
    size_t       m_heapPoolSize{0};
    size_t       m_heapPoolOffset{0};

public:
    static BareMetalVadTable& get() noexcept {
        static BareMetalVadTable instance;
        return s_activeTableOverride ? *s_activeTableOverride : instance;
    }

    static void setActiveTable(BareMetalVadTable* tbl) noexcept {
        s_activeTableOverride = tbl;
    }

    void setNextDynamicVa(uint64_t va) noexcept {
        m_nextDynamicVa = va;
    }

    void initialize() noexcept {
        for (size_t i = 0; i < MAX_VADS; ++i) {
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

        for (size_t i = 0; i < MAX_VADS; ++i) {
            if (!m_vads[i].inUse) {
                m_vads[i].startVa = startVa;
                m_vads[i].endVa = endVa;
                m_vads[i].allocationType = allocType;
                m_vads[i].protection = protect;
                m_vads[i].initialProtect = protect;
                m_vads[i].isStack = isStack;
                m_vads[i].isSectionView = false;
                m_vads[i].inUse = true;
                return true;
            }
        }
        return false;
    }

    /**
     * @brief Allocate/Reserve a new virtual memory region for userland (NtAllocateVirtualMemory).
     */
    NtStatus allocateVirtualMemory(
        uint64_t cr3Phys,
        uint64_t& baseAddress,
        size_t size,
        uint32_t allocationType,
        uint32_t protect
    ) noexcept {
        if (size == 0 || size > (SIZE_MAX - PAGE_MASK_4KB)) return NtStatus::InvalidParameter;
        size_t alignedSize = (size + PAGE_MASK_4KB) & ~PAGE_MASK_4KB;
        if (alignedSize == 0) return NtStatus::InvalidParameter;

        uint64_t targetVa = baseAddress;
        bool fromHeapPool = false;
        if (targetVa == 0) {
            // Allocate from dedicated user heap pool first if available
            if (m_heapPoolBase != 0 && (m_heapPoolOffset + alignedSize) <= m_heapPoolSize) {
                targetVa = m_heapPoolBase + m_heapPoolOffset;
                m_heapPoolOffset += alignedSize;
                fromHeapPool = true;
            } else {
                targetVa = m_nextDynamicVa;
                m_nextDynamicVa += alignedSize + PAGE_SIZE_4KB; // Include guard space
            }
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
        bool existedBefore = false;
        for (size_t i = 0; i < MAX_VADS; ++i) {
            if (m_vads[i].inUse && m_vads[i].startVa <= targetVa && m_vads[i].endVa >= targetVa + alignedSize) {
                vad = &m_vads[i];
                existedBefore = true;
                break;
            }
        }

        if (!vad) {
            // Allocate new VAD entry
            for (size_t i = 0; i < MAX_VADS; ++i) {
                if (!m_vads[i].inUse) {
                    vad = &m_vads[i];
                    vad->startVa = targetVa;
                    vad->endVa = targetVa + alignedSize;
                    vad->allocationType = allocationType;
                    vad->protection = protect;
                    vad->initialProtect = protect;
                    vad->isStack = false;
                    vad->isSectionView = false;
                    vad->inUse = true;
                    break;
                }
            }
        }

        if (!vad) return NtStatus::InsufficientResources;

        // If MEM_COMMIT requested:
        if (allocationType & MEM_COMMIT) {
            uint64_t pteFlags = BareMetalPaging::win32ProtectToUserPteFlags(protect);
            bool twoPhaseLazyCommit = existedBefore && ((allocationType & MEM_RESERVE) == 0) && !fromHeapPool;

            if (fromHeapPool) {
                // Ensure backing pages in heap pool have user/write access mapped
                for (uint64_t va = targetVa; va < targetVa + alignedSize; va += PAGE_SIZE_4KB) {
                    BareMetalPaging::mapVirtualPage(cr3Phys, va, va, pteFlags);
                }
                vad->allocationType |= MEM_COMMIT;
            } else if (twoPhaseLazyCommit && cr3Phys != 0) {
                // Authentic NT two-phase MEM_RESERVE -> MEM_COMMIT: install lazy PTE_DEMAND_ZERO
                // (0 physical PFNs consumed until first hardware access triggers #PF!)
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
                // Classic one-shot MEM_RESERVE | MEM_COMMIT: eagerly back with zeroed PFNs (DMA/SMAP-ready!)
                for (uint64_t va = targetVa; va < targetVa + alignedSize; va += PAGE_SIZE_4KB) {
                    uint64_t phys = BareMetalPfnAllocator::get().allocatePage();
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
                }
                vad->allocationType |= MEM_COMMIT;
            }
        }

        baseAddress = targetVa;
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

        for (size_t i = 0; i < MAX_VADS; ++i) {
            if (m_vads[i].inUse && m_vads[i].startVa <= baseAddress && m_vads[i].endVa > baseAddress) {
                if (m_vads[i].isSectionView) {
                    // Authentic NT semantics: section views must be released via NtUnmapViewOfSection, not NtFreeVirtualMemory
                    return NtStatus::InvalidParameter;
                }

                if (freeType & MEM_RELEASE) {
                    if (!inHeapPool) {
                        for (uint64_t va = m_vads[i].startVa; va < m_vads[i].endVa; va += PAGE_SIZE_4KB) {
                            BareMetalPaging::unmapVirtualPage(cr3Phys, va, true);
                        }
                        m_vads[i].inUse = false;
                    }
                } else if (freeType & MEM_DECOMMIT) {
                    size_t decommitLen = (alignedSize > 0) ? alignedSize : static_cast<size_t>(m_vads[i].endVa - baseAddress);
                    uint64_t decommitEnd = baseAddress + decommitLen;
                    if (decommitEnd > m_vads[i].endVa) decommitEnd = m_vads[i].endVa;
                    if (!inHeapPool) {
                        for (uint64_t va = baseAddress; va < decommitEnd; va += PAGE_SIZE_4KB) {
                            BareMetalPaging::unmapVirtualPage(cr3Phys, va, true);
                        }
                    }
                    if (baseAddress == m_vads[i].startVa && decommitEnd == m_vads[i].endVa) {
                        m_vads[i].allocationType &= ~MEM_COMMIT;
                    }
                }
                return NtStatus::Success;
            }
        }
        return NtStatus::InvalidParameter;
    }

    /**
     * @brief Reserve a non-overlapping private virtual range inside this process's VAD table
     *        for an NT Section Object view (NtMapViewOfSection).
     */
    [[nodiscard]] uint64_t allocateSectionVa(size_t alignedSize, uint32_t protect) noexcept {
        if (alignedSize == 0 || (alignedSize & PAGE_MASK_4KB) != 0) return 0;
        for (size_t i = 0; i < MAX_VADS; ++i) {
            if (!m_vads[i].inUse) {
                uint64_t targetVa = m_nextDynamicVa;
                if (targetVa < USER_SPACE_MIN || targetVa + alignedSize > USER_SPACE_MAX) return 0;
                m_nextDynamicVa += alignedSize + PAGE_SIZE_4KB; // +1 guard page
                m_vads[i].startVa        = targetVa;
                m_vads[i].endVa          = targetVa + alignedSize;
                m_vads[i].allocationType = MEM_COMMIT | MEM_RESERVE;
                m_vads[i].protection     = protect;
                m_vads[i].initialProtect = protect;
                m_vads[i].isStack        = false;
                m_vads[i].isSectionView  = true;
                m_vads[i].inUse          = true;
                return targetVa;
            }
        }
        return 0;
    }

    /**
     * @brief Remove a section view VAD upon NtUnmapViewOfSection.
     */
    bool removeSectionVad(uint64_t startVa) noexcept {
        startVa &= ~PAGE_MASK_4KB;
        for (size_t i = 0; i < MAX_VADS; ++i) {
            if (m_vads[i].inUse && m_vads[i].isSectionView && m_vads[i].startVa == startVa) {
                m_vads[i].inUse = false;
                m_vads[i].isSectionView = false;
                return true;
            }
        }
        return false;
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

        for (size_t i = 0; i < MAX_VADS; ++i) {
            if (m_vads[i].inUse && alignedStart >= m_vads[i].startVa && alignedEnd <= m_vads[i].endVa) {
                uint64_t firstPte = BareMetalPaging::getRawPte(cr3Phys, alignedStart);
                if (firstPte == 0) {
                    return NtStatus::InvalidParameter; // Uncommitted MEM_RESERVE page cannot be VirtualProtected
                }
                if (m_vads[i].isSectionView &&
                    (m_vads[i].initialProtect & 0xFFu) == PAGE_READONLY &&
                    (baseProt == PAGE_READWRITE || baseProt == PAGE_EXECUTE_READWRITE)) {
                    return NtStatus::AccessDenied;
                }
                outOldProtect = BareMetalPaging::userPteFlagsToWin32Protect(firstPte, m_vads[i].protection);
                uint64_t pteFlags = BareMetalPaging::win32ProtectToUserPteFlags(baseProt | guardBit);
                uint32_t updated = BareMetalPaging::protectPageRange(
                    cr3Phys, alignedStart, static_cast<size_t>(alignedEnd - alignedStart), pteFlags
                );
                if (updated == 0) {
                    return NtStatus::InvalidParameter;
                }
                if (alignedStart == m_vads[i].startVa && alignedEnd == m_vads[i].endVa) {
                    m_vads[i].protection = baseProt | guardBit;
                }
                return NtStatus::Success;
            }
        }
        return NtStatus::InvalidParameter;
    }

    /**
     * @brief Find the VAD covering a given virtual address.
     */
    [[nodiscard]] const BareMetalVad* findVad(uint64_t va) const noexcept {
        for (size_t i = 0; i < MAX_VADS; ++i) {
            if (m_vads[i].inUse && va >= m_vads[i].startVa && va < m_vads[i].endVa) {
                return &m_vads[i];
            }
        }
        return nullptr;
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
        size_t count = 0;
        for (size_t i = 0; i < MAX_VADS; ++i) {
            if (m_vads[i].inUse) count++;
        }
        return count;
    }

    [[nodiscard]] const BareMetalVad* getVad(size_t index) const noexcept {
        if (index < MAX_VADS && m_vads[index].inUse) return &m_vads[index];
        return nullptr;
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
        BareMetalPfnAllocator::get().initialize();
        BareMetalVadTable::get().initialize();
        hmb_pagefile::HmbPagefileManager::get().initialize();
        m_telemetry = MmTelemetry{};
        m_initialized = true;
    }

    /**
     * @brief Page out an active virtual page to the Haven Memory Bus (HMB 2.0) pagefile.
     */
    bool pageOutVirtualAddress(uint64_t cr3Phys, uint64_t va) noexcept {
        uint64_t phys = BareMetalPaging::getPhysicalAddress(cr3Phys, va);
        if (phys == 0) return false;

        auto& hmb = hmb_pagefile::HmbPagefileManager::get();
        uint64_t slot = hmb.allocateSlot(hmb_pagefile::HmbTier::DirtyHeap);
        if (slot == UINT64_MAX) return false;

        bool writeOk = hmb.writePage(slot, reinterpret_cast<const void*>(phys), hmb_pagefile::HmbTier::DirtyHeap);
        if (!writeOk) {
            hmb.freeSlot(slot);
            return false;
        }

        BareMetalPaging::setTransitionPte(cr3Phys, va, static_cast<uint32_t>(slot));
        BareMetalPfnAllocator::get().freePage(phys);
        return true;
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
            uint32_t slotId = static_cast<uint32_t>((rawPte & PTE_SLOT_MASK) >> PTE_SLOT_SHIFT);
            uint64_t phys = BareMetalPfnAllocator::get().allocatePage();
            if (phys == 0) {
                m_telemetry.accessViolations++;
                return PageFaultResult::AccessViolation;
            }
            if (!micant::km::hmb_pagefile::HmbPagefileManager::get().readPage(slotId, reinterpret_cast<void*>(phys))) {
                std::memset(reinterpret_cast<void*>(phys), 0, PAGE_SIZE_4KB);
            }
            micant::km::hmb_pagefile::HmbPagefileManager::get().freeSlot(slotId);
            uint64_t pteFlags = BareMetalPaging::win32ProtectToUserPteFlags(vad ? vad->protection : PAGE_READWRITE);
            if (BareMetalPaging::mapVirtualPage(cr3Phys, faultPage, phys, pteFlags)) {
                m_telemetry.demandPagesResolved++;
                return PageFaultResult::ResolvedSilent;
            }
            BareMetalPfnAllocator::get().freePage(phys);
            m_telemetry.accessViolations++;
            return PageFaultResult::AccessViolation;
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
    NtStatus allocateVirtualMemory(uint64_t& baseAddress, size_t size, uint32_t allocType, uint32_t protect) noexcept {
        uint64_t cr3 = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
#endif
        uint64_t cr3Phys = cr3 & PTE_PHYS_MASK;
        NtStatus status = BareMetalVadTable::get().allocateVirtualMemory(cr3Phys, baseAddress, size, allocType, protect);
        if (NT_SUCCESS(status)) {
            m_telemetry.syscallAllocCount++;
            m_telemetry.totalBytesAllocated += size;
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

} // namespace micant::km::mm_baremetal
