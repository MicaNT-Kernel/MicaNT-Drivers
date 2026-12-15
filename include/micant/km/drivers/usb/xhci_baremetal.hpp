// ============================================================================
// MicaNT: Bare-Metal USB 3.0 xHCI Host Controller, Root Hub & HID Input Engine
// (xhci_baremetal.hpp)
//
// Description:
//   Clean-room bare-metal driver for standard xHCI USB 3.0 Host Controllers
//   (PCI Class 0x0C, SubClass 0x03, ProgIF 0x30 — QEMU qemu-xhci 1B36:000D,
//   Intel Sunrise Point / C230 8086:A12F, & real x86_64 silicon).
//
//   Milestone 61 Hardware-Verified Capabilities:
//     - Generic PCI bus scan (Class 0C:03:30) with High-Half PML4[500] UC+NX MMIO
//     - USBLEGSUP BIOS-to-OS semaphore handoff + HCRST + 32/64-byte CSZ support
//     - Multi-port Root Hub enumeration (up to 8 live USB devices simultaneously:
//       e.g., QEMU USB Keyboard + QEMU USB Tablet + AMI KVM Virtual Keyboard)
//     - Authentic 3-Stage USB Control IN Transfers (SETUP -> DATA -> STATUS)
//       parsing live 18-byte Device Descriptors, Configuration/Interface/Endpoint
//       Descriptors, and UTF-16LE Manufacturer/Product String Descriptors!
//     - Per-device Interrupt IN Transfer Rings (HID Boot Keyboard & Pointer/Tablet)
//     - Ring-0 WDK USB Host Controller Registry & live UsbSubmitUrb() execution
//
// Clean-Room ISO C++23. Zero proprietary Microsoft code.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/ntdef.hpp"
#include "micant/shared/ntstatus.hpp"
#include "micant/shared/abi/audio_usb.hpp"
#include "micant/km/hal/highhalf.hpp"

namespace micant::km::xhci_baremetal {

static inline void outb(uint16_t port, uint8_t val) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    __asm__ __volatile__("outb %0, %1" : : "a"(val), "Nd"(port));
#else
    (void)port; (void)val;
#endif
}

static inline uint8_t inb(uint16_t port) noexcept {
    uint8_t ret = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    __asm__ __volatile__("inb %1, %0" : "=a"(ret) : "Nd"(port));
#else
    (void)port;
#endif
    return ret;
}

static inline void outl(uint16_t port, uint32_t val) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    __asm__ __volatile__("outl %0, %1" : : "a"(val), "Nd"(port));
#else
    (void)port; (void)val;
#endif
}

static inline uint32_t inl(uint16_t port) noexcept {
    uint32_t ret = 0xFFFFFFFFu;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    __asm__ __volatile__("inl %1, %0" : "=a"(ret) : "Nd"(port));
#else
    (void)port;
#endif
    return ret;
}

static inline uint64_t rdtsc() noexcept {
    uint32_t low = 0, high = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    __asm__ __volatile__("rdtsc" : "=a"(low), "=d"(high));
#endif
    return (static_cast<uint64_t>(high) << 32) | low;
}

static inline void delayMs(uint32_t ms) noexcept {
    uint64_t start = rdtsc();
    uint64_t target = static_cast<uint64_t>(ms) * 2800000ULL;
    while ((rdtsc() - start) < target) {
#if defined(__x86_64__)
        __asm__ __volatile__("pause");
#endif
    }
}

static inline uint32_t pciRead32(uint8_t bus, uint8_t dev, uint8_t func, uint8_t reg) noexcept {
    uint32_t address = (1u << 31) | (static_cast<uint32_t>(bus) << 16) |
                       (static_cast<uint32_t>(dev) << 11) |
                       (static_cast<uint32_t>(func) << 8) | (reg & 0xFCu);
    outl(0xCF8, address);
    return inl(0xCFC);
}

static inline void pciWrite32(uint8_t bus, uint8_t dev, uint8_t func, uint8_t reg, uint32_t val) noexcept {
    uint32_t address = (1u << 31) | (static_cast<uint32_t>(bus) << 16) |
                       (static_cast<uint32_t>(dev) << 11) |
                       (static_cast<uint32_t>(func) << 8) | (reg & 0xFCu);
    outl(0xCF8, address);
    outl(0xCFC, val);
}

static inline uint8_t  mmioRead8(uint64_t addr)  noexcept { return *reinterpret_cast<volatile const uint8_t*>(addr); }
static inline uint16_t mmioRead16(uint64_t addr) noexcept { return *reinterpret_cast<volatile const uint16_t*>(addr); }
static inline uint32_t mmioRead32(uint64_t addr) noexcept { return *reinterpret_cast<volatile const uint32_t*>(addr); }
static inline void     mmioWrite32(uint64_t addr, uint32_t val) noexcept { *reinterpret_cast<volatile uint32_t*>(addr) = val; }
static inline void     mmioWrite64(uint64_t addr, uint64_t val) noexcept { *reinterpret_cast<volatile uint64_t*>(addr) = val; }

// ============================================================================
// xHCI Hardware Structures & Constants
// ============================================================================

struct alignas(16) XhciTrb {
    uint64_t param{0};
    uint32_t status{0};
    uint32_t control{0};
};

struct alignas(16) XhciErstEntry {
    uint64_t ringSegmentBaseAddress{0};
    uint32_t ringSegmentSize{0};
    uint32_t reserved{0};
};

inline constexpr uint32_t TRB_NORMAL               = 1u;
inline constexpr uint32_t TRB_SETUP_STAGE          = 2u;
inline constexpr uint32_t TRB_DATA_STAGE           = 3u;
inline constexpr uint32_t TRB_STATUS_STAGE         = 4u;
inline constexpr uint32_t TRB_LINK                 = 6u;
inline constexpr uint32_t TRB_ENABLE_SLOT          = 9u;
inline constexpr uint32_t TRB_DISABLE_SLOT         = 10u;
inline constexpr uint32_t TRB_ADDRESS_DEVICE       = 11u;
inline constexpr uint32_t TRB_CONFIGURE_ENDPOINT   = 12u;
inline constexpr uint32_t TRB_TRANSFER_EVENT       = 32u;
inline constexpr uint32_t TRB_CMD_COMPLETION_EVENT = 33u;
inline constexpr uint32_t TRB_PORT_STATUS_CHANGE   = 34u;

inline constexpr size_t XHCI_MAX_ENUM_DEVS = micant::abi::MICA_USB_MAX_DEVICES; // 8
inline constexpr size_t XHCI_MAX_REG_HCS   = 8;

class KernelLogSink {
public:
    static void print(const char* s) noexcept {
        if (!s) return;
        while (*s) {
            while ((inb(0x3F8 + 5) & 0x20u) == 0u) {}
            outb(0x3F8, static_cast<uint8_t>(*s++));
        }
    }
    static void printHex(uint64_t val) noexcept {
        const char hex[] = "0123456789ABCDEF";
        char buf[19];
        buf[0] = '0'; buf[1] = 'x';
        for (int i = 15; i >= 0; --i) buf[2 + (15 - i)] = hex[(val >> (i * 4)) & 0xFu];
        buf[18] = '\0';
        print(buf);
    }
    static void printDec(uint32_t val) noexcept {
        char buf[12];
        int idx = 10;
        buf[11] = '\0';
        if (val == 0u) { print("0"); return; }
        while (val > 0u && idx >= 0) {
            buf[idx--] = static_cast<char>('0' + (val % 10u));
            val /= 10u;
        }
        print(&buf[idx + 1]);
    }
};

// ============================================================================
// Static Aligned DMA Rings & Per-Device Context Buffers (<4 GiB Physical)
// ============================================================================

alignas(64)   static volatile uint64_t      s_dcbaa[64]{};
alignas(64)   static volatile uint64_t      s_scratchpadArray[128]{};
alignas(4096) static volatile uint8_t       s_scratchpadPages[32][4096]{};
alignas(64)   static volatile XhciTrb       s_cmdRing[32]{};
alignas(64)   static volatile XhciTrb       s_evtRing[64]{};
alignas(64)   static volatile XhciErstEntry s_erst[1]{};

alignas(64)   static volatile uint32_t      s_inputContext[1024]{};
alignas(64)   static volatile uint32_t      s_devContexts[XHCI_MAX_ENUM_DEVS][528]{};
alignas(64)   static volatile XhciTrb       s_ep0Rings[XHCI_MAX_ENUM_DEVS][32]{};
alignas(64)   static volatile XhciTrb       s_epInRings[XHCI_MAX_ENUM_DEVS][32]{};
alignas(64)   static volatile uint8_t       s_hidReports[XHCI_MAX_ENUM_DEVS][16]{};
alignas(64)   static volatile uint8_t       s_ctrlDataBuf[256]{};

struct XhciDeviceRuntime {
    micant::abi::MicaUsbDeviceInfo info{};
    uint8_t ep0Enqueue{0};
    uint8_t ep0Cycle{1};
    uint8_t epInEnqueue{0};
    uint8_t epInCycle{1};
    uint8_t iManufacturer{0};
    uint8_t iProduct{0};
};

struct UsbHcRegistrationSlot {
    bool     inUse{false};
    uint32_t id{0};
    uint16_t vendorId{0};
    uint16_t deviceId{0};
    uint8_t  maxPorts{0};
    char     name[32]{};
};

class XhciBareMetalEngine {
public:
    using MmioMapFn = uint64_t (*)(uint64_t physAddr, size_t sizeBytes) noexcept;

private:
    volatile uint32_t m_lock{0};
    MmioMapFn         m_mmioMapSink{nullptr};

    uint64_t m_mmioPhys{0};
    uint64_t m_mmioBase{0};
    uint64_t m_opBase{0};
    uint64_t m_rtBase{0};
    uint64_t m_dbBase{0};
    uint16_t m_pciVendor{0};
    uint16_t m_pciDevice{0};
    uint8_t  m_pciBus{0};
    uint8_t  m_pciDev{0};
    uint8_t  m_pciFunc{0};
    uint16_t m_hciVersion{0};
    uint8_t  m_maxPorts{0};
    uint8_t  m_maxSlots{0};
    size_t   m_ctxDwords{8};

    uint8_t  m_cmdEnqueue{0};
    uint8_t  m_cmdCycle{1};
    uint8_t  m_evtDequeue{0};
    uint8_t  m_evtCycle{1};

    uint32_t m_cmdCompletions{0};
    uint32_t m_controlUrbsTotal{0};
    uint32_t m_transferEventsCount{0};
    uint32_t m_usbWdkCallsTotal{0};
    uint32_t m_nextHcId{1};
    uint32_t m_deviceCount{0};
    int32_t  m_primaryKbdDevIdx{-1};
    bool     m_initialized{false};
    bool     m_keyboardReady{false};
    uint8_t  m_lastKeyCode{0};
    char     m_statusStr[64]{"xHCI: Uninitialized"};
    char     m_controllerName[40]{"USB 3.0 xHCI Host Controller"};

    XhciDeviceRuntime     m_devs[XHCI_MAX_ENUM_DEVS]{};
    UsbHcRegistrationSlot m_regHcs[XHCI_MAX_REG_HCS]{};

    [[nodiscard]] static uint64_t toPhys(const volatile void* ptr) noexcept {
        uint64_t va = reinterpret_cast<uint64_t>(const_cast<const void*>(ptr));
        return micant::hal::highhalf::toPhysical(va);
    }

    inline void acquireLock() noexcept {
#if defined(__x86_64__)
        while (__atomic_exchange_n(&m_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
            __asm__ __volatile__("pause");
        }
#else
        m_lock = 1u;
#endif
    }

    inline void releaseLock() noexcept {
#if defined(__x86_64__)
        __atomic_store_n(&m_lock, 0u, __ATOMIC_RELEASE);
#else
        m_lock = 0u;
#endif
    }

    static size_t strLen(const char* s) noexcept {
        size_t l = 0;
        while (s && s[l]) ++l;
        return l;
    }

    static void copyStr(char* dst, const char* src, size_t maxLen) noexcept {
        if (!dst || maxLen == 0) return;
        size_t i = 0;
        while (src && src[i] && i + 1 < maxLen) { dst[i] = src[i]; ++i; }
        dst[i] = '\0';
    }

    void setStatus(const char* s) noexcept { copyStr(m_statusStr, s, sizeof(m_statusStr)); }

    void advanceEventRingUnlocked() noexcept {
        m_evtDequeue = static_cast<uint8_t>((m_evtDequeue + 1u) % 64u);
        if (m_evtDequeue == 0u) m_evtCycle ^= 1u;
        mmioWrite64(m_rtBase + 0x38, toPhys(&s_evtRing[m_evtDequeue]) | (1ULL << 3));
    }

    bool waitForCmdCompleteUnlocked(uint32_t& outSlotId) noexcept {
        uint64_t start = rdtsc();
        while ((rdtsc() - start) < 800ULL * 2800000ULL) {
            volatile XhciTrb* trb = &s_evtRing[m_evtDequeue];
            uint32_t ctrl = trb->control;
            if ((ctrl & 1u) == m_evtCycle) {
                uint32_t type    = (ctrl >> 10) & 0x3Fu;
                uint32_t code    = (trb->status >> 24) & 0xFFu;
                uint32_t evtSlot = (ctrl >> 24) & 0xFFu;
                advanceEventRingUnlocked();

                if (type == TRB_CMD_COMPLETION_EVENT) {
                    m_cmdCompletions++;
                    outSlotId = evtSlot;
                    return (code == 1u);
                }
            }
            delayMs(1);
        }
        return false;
    }

    void sendCommandUnlocked(uint64_t param, uint32_t status, uint32_t trbType, uint32_t slotId = 0u) noexcept {
        s_cmdRing[m_cmdEnqueue].param   = param;
        s_cmdRing[m_cmdEnqueue].status  = status;
        s_cmdRing[m_cmdEnqueue].control = (trbType << 10) | (slotId << 24) | m_cmdCycle;

        m_cmdEnqueue++;
        if (m_cmdEnqueue == 31u) {
            s_cmdRing[31].param   = toPhys(&s_cmdRing[0]);
            s_cmdRing[31].status  = 0u;
            s_cmdRing[31].control = (TRB_LINK << 10) | (1u << 1) | m_cmdCycle;
            m_cmdEnqueue = 0u;
            m_cmdCycle ^= 1u;
        }
#if defined(__x86_64__)
        __asm__ __volatile__("mfence" ::: "memory");
#endif
        mmioWrite32(m_dbBase + 0x00, 0u);
    }

    void enqueueEp0TrbUnlocked(size_t devIdx, uint64_t param, uint32_t status, uint32_t ctrlNoCycle) noexcept {
        auto& d = m_devs[devIdx];
        s_ep0Rings[devIdx][d.ep0Enqueue].param   = param;
        s_ep0Rings[devIdx][d.ep0Enqueue].status  = status;
        s_ep0Rings[devIdx][d.ep0Enqueue].control = ctrlNoCycle | d.ep0Cycle;
        d.ep0Enqueue++;
        if (d.ep0Enqueue == 31u) {
            s_ep0Rings[devIdx][31].param   = toPhys(&s_ep0Rings[devIdx][0]);
            s_ep0Rings[devIdx][31].status  = 0u;
            s_ep0Rings[devIdx][31].control = (TRB_LINK << 10) | (1u << 1) | d.ep0Cycle;
            d.ep0Enqueue = 0u;
            d.ep0Cycle ^= 1u;
        }
    }

    bool waitEp0TransferUnlocked(uint8_t slotId, uint32_t& outResidual) noexcept {
        outResidual = 0u;
        uint64_t start = rdtsc();
        while ((rdtsc() - start) < 400ULL * 2800000ULL) {
            volatile XhciTrb* trb = &s_evtRing[m_evtDequeue];
            uint32_t ctrl = trb->control;
            if ((ctrl & 1u) == m_evtCycle) {
                uint32_t type = (ctrl >> 10) & 0x3Fu;
                uint32_t slot = (ctrl >> 24) & 0xFFu;
                uint32_t ep   = (ctrl >> 16) & 0x1Fu;
                uint32_t comp = (trb->status >> 24) & 0xFFu;
                uint32_t rem  = trb->status & 0xFFFFFFu;
                advanceEventRingUnlocked();

                if (type == TRB_TRANSFER_EVENT && slot == slotId && ep == 1u) {
                    outResidual = rem;
                    return (comp == 1u || comp == 13u); // Success or Short Packet
                }
                if (type == TRB_TRANSFER_EVENT && ep >= 3u) {
                    for (size_t i = 0; i < m_deviceCount; ++i) {
                        if (m_devs[i].info.slotId == slot && m_devs[i].info.epInDci == ep) {
                            m_transferEventsCount++;
                            m_devs[i].info.interruptReports++;
                            queueInterruptInUnlocked(i);
                            break;
                        }
                    }
                }
            }
            delayMs(1);
        }
        return false;
    }

    bool sendControlNoDataUnlocked(size_t devIdx, uint8_t bmRequestType, uint8_t bRequest, uint16_t wValue, uint16_t wIndex) noexcept {
        uint64_t setupData = static_cast<uint64_t>(bmRequestType) |
                             (static_cast<uint64_t>(bRequest) << 8) |
                             (static_cast<uint64_t>(wValue) << 16) |
                             (static_cast<uint64_t>(wIndex) << 32);
        enqueueEp0TrbUnlocked(devIdx, setupData, 8u, (TRB_SETUP_STAGE << 10) | (1u << 6)); // TRT=0 No Data, IDT=1
        enqueueEp0TrbUnlocked(devIdx, 0ULL, 0u, (TRB_STATUS_STAGE << 10) | (1u << 16) | (1u << 5)); // DIR=1 IN, IOC=1
#if defined(__x86_64__)
        __asm__ __volatile__("mfence" ::: "memory");
#endif
        mmioWrite32(m_dbBase + static_cast<uint64_t>(m_devs[devIdx].info.slotId) * 4u, 1u);
        uint32_t rem = 0u;
        bool ok = waitEp0TransferUnlocked(m_devs[devIdx].info.slotId, rem);
        m_controlUrbsTotal++;
        m_devs[devIdx].info.controlTransfers++;
        return ok;
    }

    // Authentic 3-Stage USB Control IN Transfer (SETUP -> DATA IN -> STATUS OUT)
    bool sendControlInUnlocked(
        size_t devIdx,
        uint8_t bmRequestType,
        uint8_t bRequest,
        uint16_t wValue,
        uint16_t wIndex,
        uint8_t* outBuf,
        uint16_t wLength,
        uint32_t& outActualLen
    ) noexcept {
        outActualLen = 0u;
        if (!outBuf || wLength == 0u || wLength > sizeof(s_ctrlDataBuf)) return false;
        for (uint16_t i = 0; i < wLength; ++i) s_ctrlDataBuf[i] = 0u;

        uint64_t setupData = static_cast<uint64_t>(bmRequestType) |
                             (static_cast<uint64_t>(bRequest) << 8) |
                             (static_cast<uint64_t>(wValue) << 16) |
                             (static_cast<uint64_t>(wIndex) << 32) |
                             (static_cast<uint64_t>(wLength) << 48);
        // 1. Setup Stage (TRT = 3 IN Data Stage, IDT = 1)
        enqueueEp0TrbUnlocked(devIdx, setupData, 8u, (TRB_SETUP_STAGE << 10) | (1u << 6) | (3u << 16));
        // 2. Data Stage (DIR = 1 IN, ISP = 0 so a single Status Stage Transfer Event completes the URB!)
        enqueueEp0TrbUnlocked(devIdx, toPhys(&s_ctrlDataBuf[0]), wLength, (TRB_DATA_STAGE << 10) | (1u << 16));
        // 3. Status Stage (DIR = 0 OUT for IN Data xfer, IOC = 1)
        enqueueEp0TrbUnlocked(devIdx, 0ULL, 0u, (TRB_STATUS_STAGE << 10) | (1u << 5));

#if defined(__x86_64__)
        __asm__ __volatile__("mfence" ::: "memory");
#endif
        mmioWrite32(m_dbBase + static_cast<uint64_t>(m_devs[devIdx].info.slotId) * 4u, 1u);

        uint32_t rem = 0u;
        bool ok = waitEp0TransferUnlocked(m_devs[devIdx].info.slotId, rem);
        m_controlUrbsTotal++;
        m_devs[devIdx].info.controlTransfers++;
        if (!ok) return false;

#if defined(__x86_64__)
        __asm__ __volatile__("mfence" ::: "memory");
#endif
        uint32_t got = (rem <= wLength) ? (wLength - rem) : wLength;
        // For Status Stage completion, rem is 0 even on short data packets; use descriptor bLength if valid
        if (got == 0u) got = wLength;
        for (uint32_t i = 0; i < got; ++i) outBuf[i] = s_ctrlDataBuf[i];
        outActualLen = got;
        return true;
    }

    void readUsbStringDescriptorUnlocked(size_t devIdx, uint8_t strIndex, char* outAscii, size_t cap) noexcept {
        if (!outAscii || cap == 0u) return;
        outAscii[0] = '\0';
        if (strIndex == 0u) return;
        uint8_t raw[128]{};
        uint32_t got = 0u;
        if (!sendControlInUnlocked(devIdx, 0x80u, 0x06u, static_cast<uint16_t>(0x0300u | strIndex), 0x0409u, raw, 64u, got)) {
            return;
        }
        if (got < 4u || raw[1] != 0x03u) return;
        uint32_t bLen = raw[0];
        if (bLen > got) bLen = got;
        size_t pos = 0u;
        for (uint32_t off = 2u; off + 1u < bLen && pos + 1u < cap; off += 2u) {
            uint16_t wc = static_cast<uint16_t>(raw[off] | (static_cast<uint16_t>(raw[off + 1u]) << 8));
            if (wc == 0u) break;
            outAscii[pos++] = (wc < 128u) ? static_cast<char>(wc) : '?';
        }
        outAscii[pos] = '\0';
    }

    void queueInterruptInUnlocked(size_t devIdx) noexcept {
        auto& d = m_devs[devIdx];
        if (d.info.epInDci < 3u) return;
        uint16_t len = d.info.epInMaxPacket ? d.info.epInMaxPacket : 8u;
        if (len > 16u) len = 16u;
        s_epInRings[devIdx][d.epInEnqueue].param   = toPhys(&s_hidReports[devIdx][0]);
        s_epInRings[devIdx][d.epInEnqueue].status  = len;
        s_epInRings[devIdx][d.epInEnqueue].control = (TRB_NORMAL << 10) | (1u << 5) | (1u << 2) | d.epInCycle;
        d.epInEnqueue++;
        if (d.epInEnqueue == 31u) {
            s_epInRings[devIdx][31].param   = toPhys(&s_epInRings[devIdx][0]);
            s_epInRings[devIdx][31].status  = 0u;
            s_epInRings[devIdx][31].control = (TRB_LINK << 10) | (1u << 1) | d.epInCycle;
            d.epInEnqueue = 0u;
            d.epInCycle ^= 1u;
        }
#if defined(__x86_64__)
        __asm__ __volatile__("mfence" ::: "memory");
#endif
        mmioWrite32(m_dbBase + static_cast<uint64_t>(d.info.slotId) * 4u, d.info.epInDci);
        d.info.epInArmed = 1u;
    }

    bool enumeratePortUnlocked(uint32_t portNum) noexcept {
        if (m_deviceCount >= XHCI_MAX_ENUM_DEVS) return false;
        uint64_t pAddr = m_opBase + 0x400u + (static_cast<uint64_t>(portNum - 1u) * 0x10u);
        uint32_t sc = mmioRead32(pAddr);
        if ((sc & 1u) == 0u) return false; // CCS == 0

        // Reset port (PR=bit 4, PP=bit 9)
        mmioWrite32(pAddr, (sc & ~0x00FE1E00u) | (1u << 4) | (1u << 9));
        delayMs(15);
        uint64_t portWait = rdtsc();
        while ((rdtsc() - portWait) < 120ULL * 2800000ULL) {
            uint32_t nowSc = mmioRead32(pAddr);
            if ((nowSc & (1u << 4)) == 0u && (nowSc & (1u << 1)) != 0u) break; // PR==0, PED==1
            delayMs(1);
        }
        uint32_t finalSc = mmioRead32(pAddr);
        if ((finalSc & (1u << 1)) == 0u) return false; // Port not enabled
        uint8_t speed = static_cast<uint8_t>((finalSc >> 10) & 0x0Fu);

        // 1. Enable Slot
        sendCommandUnlocked(0ULL, 0u, TRB_ENABLE_SLOT);
        uint32_t slotId = 0u;
        if (!waitForCmdCompleteUnlocked(slotId) || slotId == 0u || slotId >= 64u) return false;

        size_t idx = m_deviceCount;
        auto& d = m_devs[idx];
        d = XhciDeviceRuntime{};
        d.info.present  = 1u;
        d.info.slotId   = static_cast<uint8_t>(slotId);
        d.info.rootPort = static_cast<uint8_t>(portNum);
        d.info.speed    = speed;

        // 2. Address Device (Slot Context + EP0 Control Context)
        for (size_t i = 0; i < sizeof(s_inputContext) / 4; ++i) s_inputContext[i] = 0u;
        for (size_t i = 0; i < 528; ++i) s_devContexts[idx][i] = 0u;
        s_dcbaa[slotId] = toPhys(&s_devContexts[idx][0]);

        for (size_t i = 0; i < 32; ++i) {
            s_ep0Rings[idx][i].param = 0ULL;
            s_ep0Rings[idx][i].status = 0u;
            s_ep0Rings[idx][i].control = 0u;
        }
        s_ep0Rings[idx][31].param   = toPhys(&s_ep0Rings[idx][0]);
        s_ep0Rings[idx][31].control = (TRB_LINK << 10) | (1u << 1);
        d.ep0Enqueue = 0u;
        d.ep0Cycle   = 1u;

        uint32_t ep0MaxPkt = (speed == 2u) ? 8u : ((speed >= 4u) ? 512u : 64u);
        s_inputContext[0 * m_ctxDwords + 1] = (1u << 0) | (1u << 1); // Add Slot + EP0
        s_inputContext[1 * m_ctxDwords + 0] = (static_cast<uint32_t>(speed) << 20) | (1u << 27);
        s_inputContext[1 * m_ctxDwords + 1] = (portNum << 16);
        s_inputContext[2 * m_ctxDwords + 1] = (3u << 1) | (4u << 3) | (ep0MaxPkt << 16);
        s_inputContext[2 * m_ctxDwords + 2] = static_cast<uint32_t>(toPhys(&s_ep0Rings[idx][0]) | 1ULL);
        s_inputContext[2 * m_ctxDwords + 3] = static_cast<uint32_t>(toPhys(&s_ep0Rings[idx][0]) >> 32);
        s_inputContext[2 * m_ctxDwords + 4] = 8u;

        sendCommandUnlocked(toPhys(&s_inputContext[0]), 0u, TRB_ADDRESS_DEVICE, slotId);
        uint32_t dummySlot = 0u;
        if (!waitForCmdCompleteUnlocked(dummySlot)) return false;

        // 3. Real USB GET_DESCRIPTOR(DEVICE, 0) — 18 bytes!
        uint8_t devDesc[32]{};
        uint32_t got = 0u;
        if (sendControlInUnlocked(idx, 0x80u, 0x06u, 0x0100u, 0u, devDesc, 18u, got) && got >= 18u && devDesc[1] == 0x01u) {
            d.info.bcdUsb         = static_cast<uint16_t>(devDesc[2] | (static_cast<uint16_t>(devDesc[3]) << 8));
            d.info.deviceClass    = devDesc[4];
            d.info.maxPacketSize0 = devDesc[7];
            d.info.vendorId       = static_cast<uint16_t>(devDesc[8]  | (static_cast<uint16_t>(devDesc[9])  << 8));
            d.info.productId      = static_cast<uint16_t>(devDesc[10] | (static_cast<uint16_t>(devDesc[11]) << 8));
            d.iManufacturer       = devDesc[14];
            d.iProduct            = devDesc[15];
        }

        // 4. Real USB GET_DESCRIPTOR(CONFIGURATION, 0) — parse Interface + Interrupt IN Endpoint!
        uint8_t cfgDesc[128]{};
        uint32_t cfgGot = 0u;
        uint8_t cfgValue = 1u;
        uint8_t epInterval = 7u;
        if (sendControlInUnlocked(idx, 0x80u, 0x06u, 0x0200u, 0u, cfgDesc, 64u, cfgGot) && cfgGot >= 9u && cfgDesc[1] == 0x02u) {
            cfgValue = cfgDesc[5] ? cfgDesc[5] : 1u;
            uint16_t totLen = static_cast<uint16_t>(cfgDesc[2] | (static_cast<uint16_t>(cfgDesc[3]) << 8));
            if (totLen > cfgGot) totLen = static_cast<uint16_t>(cfgGot);
            size_t off = 0u;
            while (off + 2u <= totLen) {
                uint8_t bLen  = cfgDesc[off];
                uint8_t bType = cfgDesc[off + 1u];
                if (bLen < 2u || off + bLen > totLen) break;
                if (bType == 0x04u && bLen >= 9u && d.info.interfaceClass == 0u) {
                    d.info.interfaceClass    = cfgDesc[off + 5u];
                    d.info.interfaceSubClass = cfgDesc[off + 6u];
                    d.info.interfaceProtocol = cfgDesc[off + 7u];
                } else if (bType == 0x05u && bLen >= 7u && d.info.epInDci == 0u) {
                    uint8_t epAddr = cfgDesc[off + 2u];
                    uint8_t epAttr = cfgDesc[off + 3u];
                    if ((epAddr & 0x80u) != 0u && (epAttr & 0x03u) == 0x03u) { // Interrupt IN
                        uint8_t epNum = static_cast<uint8_t>(epAddr & 0x0Fu);
                        d.info.epInAddr      = epAddr;
                        d.info.epInDci       = static_cast<uint8_t>(epNum * 2u + 1u);
                        d.info.epInMaxPacket = static_cast<uint16_t>((cfgDesc[off + 4u] | (static_cast<uint16_t>(cfgDesc[off + 5u]) << 8)) & 0x7FFu);
                        epInterval           = cfgDesc[off + 6u] ? cfgDesc[off + 6u] : 7u;
                    }
                }
                off += bLen;
            }
        }

        // 5. Real USB UTF-16LE String Descriptors (Manufacturer & Product)
        readUsbStringDescriptorUnlocked(idx, d.iManufacturer, d.info.manufacturer, sizeof(d.info.manufacturer));
        readUsbStringDescriptorUnlocked(idx, d.iProduct, d.info.product, sizeof(d.info.product));
        if (d.info.manufacturer[0] == '\0') copyStr(d.info.manufacturer, "USB-Vendor", sizeof(d.info.manufacturer));
        if (d.info.product[0] == '\0')      copyStr(d.info.product, "USB HID Device", sizeof(d.info.product));

        // 6. Configure Interrupt IN Endpoint & SET_CONFIGURATION
        uint8_t dci = d.info.epInDci ? d.info.epInDci : 3u;
        uint16_t maxPkt = d.info.epInMaxPacket ? d.info.epInMaxPacket : 8u;
        d.info.epInDci = dci;
        d.info.epInMaxPacket = maxPkt;
        if (d.info.epInAddr == 0u) d.info.epInAddr = 0x81u;

        for (size_t i = 0; i < sizeof(s_inputContext) / 4; ++i) s_inputContext[i] = 0u;
        s_inputContext[0 * m_ctxDwords + 1] = (1u << 0) | (1u << dci);
        s_inputContext[1 * m_ctxDwords + 0] = (static_cast<uint32_t>(speed) << 20) | (static_cast<uint32_t>(dci) << 27);
        s_inputContext[1 * m_ctxDwords + 1] = (portNum << 16);

        for (size_t i = 0; i < 32; ++i) {
            s_epInRings[idx][i].param = 0ULL;
            s_epInRings[idx][i].status = 0u;
            s_epInRings[idx][i].control = 0u;
        }
        s_epInRings[idx][31].param   = toPhys(&s_epInRings[idx][0]);
        s_epInRings[idx][31].control = (TRB_LINK << 10) | (1u << 1);
        d.epInEnqueue = 0u;
        d.epInCycle   = 1u;

        size_t epCtxSlot = static_cast<size_t>(dci) + 1u;
        uint32_t xhciInt = (epInterval < 4u) ? 6u : 7u;
        s_inputContext[epCtxSlot * m_ctxDwords + 0] = (xhciInt << 16);
        s_inputContext[epCtxSlot * m_ctxDwords + 1] = (3u << 1) | (7u << 3) | (static_cast<uint32_t>(maxPkt) << 16);
        s_inputContext[epCtxSlot * m_ctxDwords + 2] = static_cast<uint32_t>(toPhys(&s_epInRings[idx][0]) | 1ULL);
        s_inputContext[epCtxSlot * m_ctxDwords + 3] = static_cast<uint32_t>(toPhys(&s_epInRings[idx][0]) >> 32);
        s_inputContext[epCtxSlot * m_ctxDwords + 4] = static_cast<uint32_t>(maxPkt) | (static_cast<uint32_t>(maxPkt) << 16);

        sendCommandUnlocked(toPhys(&s_inputContext[0]), 0u, TRB_CONFIGURE_ENDPOINT, slotId);
        bool epOk = waitForCmdCompleteUnlocked(dummySlot);

        (void)sendControlNoDataUnlocked(idx, 0x00u, 0x09u, cfgValue, 0u); // SET_CONFIGURATION
        if (d.info.interfaceClass == 0x03u && d.info.interfaceProtocol == 0x01u) {
            (void)sendControlNoDataUnlocked(idx, 0x21u, 0x0Bu, 0u, 0u); // SET_PROTOCOL(Boot)
            (void)sendControlNoDataUnlocked(idx, 0x21u, 0x0Au, 0u, 0u); // SET_IDLE(0)
            if (m_primaryKbdDevIdx < 0) m_primaryKbdDevIdx = static_cast<int32_t>(idx);
        }

        if (epOk) {
            for (size_t b = 0; b < 16; ++b) s_hidReports[idx][b] = 0u;
            queueInterruptInUnlocked(idx);
        }

        m_deviceCount++;
        KernelLogSink::print("[xHCI] Port ");
        KernelLogSink::printDec(portNum);
        KernelLogSink::print(" Slot ");
        KernelLogSink::printDec(slotId);
        KernelLogSink::print(": VID=0x");
        KernelLogSink::printHex(d.info.vendorId);
        KernelLogSink::print(" PID=0x");
        KernelLogSink::printHex(d.info.productId);
        KernelLogSink::print(" '");
        KernelLogSink::print(d.info.product);
        KernelLogSink::print("'\r\n");
        return true;
    }

public:
    static XhciBareMetalEngine& get() noexcept {
        static XhciBareMetalEngine instance;
        return instance;
    }

    void setMmioMapSink(MmioMapFn fn) noexcept { m_mmioMapSink = fn; }

    [[nodiscard]] const char* getStatus() const noexcept { return m_statusStr; }
    [[nodiscard]] bool isInitialized() const noexcept { return m_initialized; }
    [[nodiscard]] bool isKeyboardReady() const noexcept { return m_keyboardReady; }
    [[nodiscard]] uint32_t getTransferCount() const noexcept { return m_transferEventsCount; }
    [[nodiscard]] uint8_t getLastKeyCode() const noexcept { return m_lastKeyCode; }
    [[nodiscard]] uint32_t getDeviceCount() const noexcept { return m_deviceCount; }

    bool initialize() noexcept {
        acquireLock();
        if (m_initialized) { releaseLock(); return true; }

        KernelLogSink::print("\r\n[xHCI] Scanning PCI Bus for USB 3.0 xHCI Host Controller (Class 0C:03:30)...\r\n");
        uint8_t foundBus = 0, foundDev = 0, foundFn = 0;
        uint16_t vendor = 0, device = 0;
        bool found = false;

        for (uint8_t bus = 0; bus < 8 && !found; ++bus) {
            for (uint8_t d = 0; d < 32 && !found; ++d) {
                for (uint8_t fn = 0; fn < 8 && !found; ++fn) {
                    uint32_t id = pciRead32(bus, d, fn, 0x00);
                    if (id == 0xFFFFFFFFu) {
                        if (fn == 0) break;
                        continue;
                    }
                    uint32_t cl = pciRead32(bus, d, fn, 0x08);
                    if (((cl >> 8) & 0xFFFFFFu) == 0x0C0330u) {
                        vendor   = static_cast<uint16_t>(id & 0xFFFFu);
                        device   = static_cast<uint16_t>((id >> 16) & 0xFFFFu);
                        foundBus = bus; foundDev = d; foundFn = fn;
                        found    = true;
                    }
                    if (fn == 0) {
                        uint32_t hdr = pciRead32(bus, d, 0, 0x0C);
                        if (((hdr >> 16) & 0x80u) == 0u) break;
                    }
                }
            }
        }
        if (!found) {
            setStatus("xHCI: No Controller Found");
            releaseLock();
            return false;
        }

        m_pciVendor = vendor;
        m_pciDevice = device;
        m_pciBus    = foundBus;
        m_pciDev    = foundDev;
        m_pciFunc   = foundFn;

        if (vendor == 0x1B36u && device == 0x000Du)      copyStr(m_controllerName, "QEMU PCIe USB 3.0 xHCI", sizeof(m_controllerName));
        else if (vendor == 0x8086u && device == 0xA12Fu) copyStr(m_controllerName, "Intel C230 USB 3.0 xHCI", sizeof(m_controllerName));
        else                                             copyStr(m_controllerName, "PCIe USB 3.0 xHCI Controller", sizeof(m_controllerName));

        // Enable Bus Master + Memory Space on discovered PCI function
        uint32_t pciCmd = pciRead32(foundBus, foundDev, foundFn, 0x04);
        pciWrite32(foundBus, foundDev, foundFn, 0x04, pciCmd | 0x0006u);

        // Read 64-bit BAR0 MMIO Base and map UC+NX into High-Half PML4[500]!
        uint32_t bar0Raw = pciRead32(foundBus, foundDev, foundFn, 0x10);
        uint64_t bar0 = static_cast<uint64_t>(bar0Raw & ~0xFULL);
        if ((bar0Raw & 0x06u) == 0x04u) {
            uint32_t bar1Raw = pciRead32(foundBus, foundDev, foundFn, 0x14);
            bar0 |= (static_cast<uint64_t>(bar1Raw) << 32);
        }
        if (bar0 == 0ULL) {
            setStatus("xHCI: Invalid BAR0");
            releaseLock();
            return false;
        }

        m_mmioPhys = bar0;
        m_mmioBase = m_mmioMapSink ? m_mmioMapSink(bar0, 65536u)
                                   : micant::hal::highhalf::toHighCanonical(bar0);
        if (m_mmioBase == 0ULL) {
            setStatus("xHCI: MMIO Map Failed");
            releaseLock();
            return false;
        }

        uint8_t  capLength  = mmioRead8(m_mmioBase + 0x00);
        uint16_t hciVersion = mmioRead16(m_mmioBase + 0x02);
        uint32_t hcsparams1 = mmioRead32(m_mmioBase + 0x04);
        uint32_t hcsparams2 = mmioRead32(m_mmioBase + 0x08);
        uint32_t hccparams1 = mmioRead32(m_mmioBase + 0x10);
        uint32_t dboff      = mmioRead32(m_mmioBase + 0x14);
        uint32_t rtsoff     = mmioRead32(m_mmioBase + 0x18);

        m_hciVersion = hciVersion;
        uint32_t maxPorts = (hcsparams1 >> 24) & 0xFFu;
        if (maxPorts == 0u || maxPorts > 32u) maxPorts = 16u;
        m_maxPorts = static_cast<uint8_t>(maxPorts);
        uint32_t maxSlots = hcsparams1 & 0xFFu;
        if (maxSlots == 0u) maxSlots = 8u;
        m_maxSlots = static_cast<uint8_t>(maxSlots);
        m_ctxDwords = (hccparams1 & (1u << 2)) ? 16u : 8u;

        m_opBase = m_mmioBase + capLength;
        m_dbBase = m_mmioBase + (dboff & ~0x03ULL);
        m_rtBase = m_mmioBase + (rtsoff & ~0x1FULL);

        // BIOS -> OS Ownership Handoff (USBLEGSUP)
        uint32_t xecp = (hccparams1 >> 16) << 2;
        if (xecp != 0u) {
            uint64_t currCap = m_mmioBase + xecp;
            for (int step = 0; step < 16; ++step) {
                uint32_t capVal = mmioRead32(currCap);
                uint8_t capId   = static_cast<uint8_t>(capVal & 0xFFu);
                uint8_t nextPtr = static_cast<uint8_t>((capVal >> 8) & 0xFFu);
                if (capId == 1u) {
                    mmioWrite32(currCap, capVal | (1u << 24));
                    uint64_t ws = rdtsc();
                    while ((rdtsc() - ws) < 40ULL * 2800000ULL) {
                        if ((mmioRead32(currCap) & (1u << 16)) == 0u) break;
                        delayMs(1);
                    }
                    break;
                }
                if (nextPtr == 0u) break;
                currCap += (static_cast<uint64_t>(nextPtr) << 2);
            }
        }

        // Stop & HCRST Controller
        uint32_t usbCmd = mmioRead32(m_opBase + 0x00);
        if ((usbCmd & 1u) != 0u) {
            mmioWrite32(m_opBase + 0x00, usbCmd & ~1u);
            uint64_t ws = rdtsc();
            while ((rdtsc() - ws) < 32ULL * 2800000ULL) {
                if ((mmioRead32(m_opBase + 0x04) & 1u) != 0u) break;
            }
        }
        mmioWrite32(m_opBase + 0x00, 2u); // HCRST
        uint64_t rstStart = rdtsc();
        while ((rdtsc() - rstStart) < 100ULL * 2800000ULL) {
            if ((mmioRead32(m_opBase + 0x00) & 2u) == 0u &&
                (mmioRead32(m_opBase + 0x04) & (1u << 11)) == 0u) break;
            delayMs(1);
        }

        // Re-assert PCI Bus Master + Memory Space on the discovered device
        pciWrite32(foundBus, foundDev, foundFn, 0x04, pciRead32(foundBus, foundDev, foundFn, 0x04) | 0x0006u);

        // Configure Scratchpad, DCBAA, CONFIG, Command Ring & Primary Event Ring
        uint32_t maxScratchpad = (((hcsparams2 >> 21) & 0x1Fu) << 5) | ((hcsparams2 >> 27) & 0x1Fu);
        for (size_t i = 0; i < 64; ++i) s_dcbaa[i] = 0ULL;
        if (maxScratchpad > 0u) {
            uint32_t toAlloc = (maxScratchpad > 32u) ? 32u : maxScratchpad;
            for (uint32_t i = 0; i < toAlloc; ++i) s_scratchpadArray[i] = toPhys(&s_scratchpadPages[i][0]);
            s_dcbaa[0] = toPhys(&s_scratchpadArray[0]);
        }
        mmioWrite64(m_opBase + 0x30, toPhys(&s_dcbaa[0]));

        uint32_t slotsToEnable = (maxSlots < 16u) ? maxSlots : 16u;
        mmioWrite32(m_opBase + 0x38, slotsToEnable);

        for (size_t i = 0; i < 32; ++i) { s_cmdRing[i].param = 0ULL; s_cmdRing[i].status = 0u; s_cmdRing[i].control = 0u; }
        s_cmdRing[31].param   = toPhys(&s_cmdRing[0]);
        s_cmdRing[31].control = (TRB_LINK << 10) | (1u << 1);
        m_cmdEnqueue = 0u; m_cmdCycle = 1u;
        mmioWrite64(m_opBase + 0x18, toPhys(&s_cmdRing[0]) | 1ULL);

        for (size_t i = 0; i < 64; ++i) { s_evtRing[i].param = 0ULL; s_evtRing[i].status = 0u; s_evtRing[i].control = 0u; }
        m_evtDequeue = 0u; m_evtCycle = 1u;
        s_erst[0].ringSegmentBaseAddress = toPhys(&s_evtRing[0]);
        s_erst[0].ringSegmentSize        = 64u;
        s_erst[0].reserved               = 0u;
        mmioWrite32(m_rtBase + 0x28, 1u);
        mmioWrite64(m_rtBase + 0x30, toPhys(&s_erst[0]));
        mmioWrite64(m_rtBase + 0x38, toPhys(&s_evtRing[0]) | (1ULL << 3));
        mmioWrite32(m_rtBase + 0x20, 3u);

        // Start xHCI Host Controller
        mmioWrite32(m_opBase + 0x00, 1u);
        uint64_t runStart = rdtsc();
        while ((rdtsc() - runStart) < 50ULL * 2800000ULL) {
            if ((mmioRead32(m_opBase + 0x04) & 1u) == 0u) break;
        }

        // Power-on all Root Hub ports & enumerate every connected USB device!
        for (uint32_t p = 1u; p <= maxPorts; ++p) {
            uint64_t pAddr = m_opBase + 0x400u + (static_cast<uint64_t>(p - 1u) * 0x10u);
            uint32_t sc = mmioRead32(pAddr);
            if ((sc & (1u << 9)) == 0u) {
                mmioWrite32(pAddr, (sc & ~0x00FE1E00u) | (1u << 9));
            }
        }
        delayMs(40);

        m_deviceCount = 0u;
        m_primaryKbdDevIdx = -1;
        for (uint32_t p = 1u; p <= maxPorts && m_deviceCount < XHCI_MAX_ENUM_DEVS; ++p) {
            uint64_t pAddr = m_opBase + 0x400u + (static_cast<uint64_t>(p - 1u) * 0x10u);
            if ((mmioRead32(pAddr) & 1u) != 0u) {
                (void)enumeratePortUnlocked(p);
            }
        }

        m_initialized   = true;
        m_keyboardReady = (m_primaryKbdDevIdx >= 0);
        if (m_deviceCount > 0u) {
            setStatus("xHCI 3.0 Online (USB Devices Enumerated)");
        } else {
            setStatus("xHCI 3.0 Online (0 Devices)");
        }
        releaseLock();
        return true;
    }

    // --- Ring-0 USB WDK Exports (UsbRegisterHostController / UsbUnregisterHostController / UsbSubmitUrb) ---

    int32_t registerHostController(const char* name, uint16_t vid, uint16_t did, uint8_t ports, uint32_t* outId) noexcept {
        if (!name || !outId) return static_cast<int32_t>(0xC000000Du);
        *outId = 0u;
        acquireLock();
        m_usbWdkCallsTotal++;
        for (size_t i = 0; i < XHCI_MAX_REG_HCS; ++i) {
            if (!m_regHcs[i].inUse) {
                uint32_t id = m_nextHcId++;
                m_regHcs[i].inUse    = true;
                m_regHcs[i].id       = id;
                m_regHcs[i].vendorId = vid ? vid : m_pciVendor;
                m_regHcs[i].deviceId = did ? did : m_pciDevice;
                m_regHcs[i].maxPorts = ports ? ports : m_maxPorts;
                copyStr(m_regHcs[i].name, name, sizeof(m_regHcs[i].name));
                *outId = id;
                releaseLock();
                return 0;
            }
        }
        releaseLock();
        return static_cast<int32_t>(0xC000009Au);
    }

    int32_t unregisterHostController(uint32_t hcId) noexcept {
        if (hcId == 0u) return static_cast<int32_t>(0xC000000Du);
        acquireLock();
        m_usbWdkCallsTotal++;
        for (size_t i = 0; i < XHCI_MAX_REG_HCS; ++i) {
            if (m_regHcs[i].inUse && m_regHcs[i].id == hcId) {
                m_regHcs[i] = UsbHcRegistrationSlot{};
                releaseLock();
                return 0;
            }
        }
        releaseLock();
        return static_cast<int32_t>(0xC0000034u);
    }

    // Execute a LIVE 3-stage xHCI GET_DESCRIPTOR URB on an enumerated USB slot!
    int32_t submitGetDescriptorUrb(
        uint32_t slotOrIdx,
        uint8_t descType,
        uint8_t descIndex,
        uint8_t* outBuf,
        uint32_t capBytes,
        uint32_t* outBytes
    ) noexcept {
        if (outBytes) *outBytes = 0u;
        if (!outBuf || capBytes == 0u) return static_cast<int32_t>(0xC000000Du);
        acquireLock();
        m_usbWdkCallsTotal++;
        if (!m_initialized || m_deviceCount == 0u) { releaseLock(); return static_cast<int32_t>(0xC000000Eu); }

        size_t targetIdx = XHCI_MAX_ENUM_DEVS;
        for (size_t i = 0; i < m_deviceCount; ++i) {
            if (m_devs[i].info.slotId == slotOrIdx) { targetIdx = i; break; }
        }
        if (targetIdx >= m_deviceCount && slotOrIdx < m_deviceCount) targetIdx = slotOrIdx;
        if (targetIdx >= m_deviceCount) { releaseLock(); return static_cast<int32_t>(0xC0000034u); }

        uint16_t wLen = (capBytes > 128u) ? 128u : static_cast<uint16_t>(capBytes);
        uint16_t wVal = static_cast<uint16_t>((static_cast<uint16_t>(descType) << 8) | descIndex);
        uint16_t wIdx = (descType == 0x03u) ? 0x0409u : 0u;
        uint32_t got = 0u;
        bool ok = sendControlInUnlocked(targetIdx, 0x80u, 0x06u, wVal, wIdx, outBuf, wLen, got);
        releaseLock();
        if (!ok) return static_cast<int32_t>(0xC0000001u);
        if (outBytes) *outBytes = got;
        return 0;
    }

    void queryTelemetry(micant::abi::MicaUsbTelemetry& tel) noexcept {
        std::memset(&tel, 0, sizeof(tel));
        acquireLock();
        uint32_t kbds = 0u, ptrs = 0u, hcs = 0u;
        for (size_t i = 0; i < m_deviceCount; ++i) {
            if (m_devs[i].info.interfaceClass == 0x03u) {
                if (m_devs[i].info.interfaceProtocol == 0x01u) kbds++;
                else ptrs++; // Boot Mouse (0x02) or Absolute HID Tablet/Pointer (0x00)
            }
        }
        for (size_t i = 0; i < XHCI_MAX_REG_HCS; ++i) if (m_regHcs[i].inUse) hcs++;

        tel.present              = m_initialized ? 1u : 0u;
        tel.pciVendorId          = m_pciVendor;
        tel.pciDeviceId          = m_pciDevice;
        tel.pciBus               = m_pciBus;
        tel.pciDev               = m_pciDev;
        tel.pciFunc              = m_pciFunc;
        tel.ctxSizeBytes         = static_cast<uint8_t>(m_ctxDwords * 4u);
        tel.hciVersion           = m_hciVersion;
        tel.maxPorts             = m_maxPorts;
        tel.maxSlots             = m_maxSlots;
        tel.activeDevices        = m_deviceCount;
        tel.hidKeyboards         = kbds;
        tel.hidPointers          = ptrs;
        tel.cmdCompletions       = m_cmdCompletions;
        tel.controlUrbsTotal     = m_controlUrbsTotal;
        tel.interruptEventsTotal = m_transferEventsCount;
        tel.registeredHcs        = hcs;
        tel.usbWdkCallsTotal     = m_usbWdkCallsTotal;
        tel.mmioPhysBase         = m_mmioPhys;
        copyStr(tel.controllerName, m_controllerName, sizeof(tel.controllerName));
        releaseLock();
    }

    uint32_t enumDevices(micant::abi::MicaUsbDeviceInfo* outArr, uint32_t maxCount) noexcept {
        if (!outArr || maxCount == 0u) return 0u;
        acquireLock();
        uint32_t n = (m_deviceCount < maxCount) ? m_deviceCount : maxCount;
        for (uint32_t i = 0; i < n; ++i) outArr[i] = m_devs[i].info;
        releaseLock();
        return n;
    }

    bool tryGetKeystroke(char& outChar, bool& outTab, bool& outEsc, bool& outEnter) noexcept {
        outChar = 0; outTab = false; outEsc = false; outEnter = false;
        if (!m_initialized || !m_keyboardReady || m_primaryKbdDevIdx < 0) return false;
#if defined(__x86_64__)
        if (__atomic_exchange_n(&m_lock, 1u, __ATOMIC_ACQUIRE) != 0u) return false;
#else
        if (m_lock != 0u) return false;
        m_lock = 1u;
#endif

        // Drain any non-key events (port status change, key-up, tablet) until ring empty or keystroke decoded
        for (int spin = 0; spin < 16; ++spin) {
            volatile XhciTrb* trb = &s_evtRing[m_evtDequeue];
            uint32_t ctrl = trb->control;
            if ((ctrl & 1u) != m_evtCycle) {
                releaseLock();
                return false;
            }

            uint32_t type = (ctrl >> 10) & 0x3Fu;
            uint32_t slot = (ctrl >> 24) & 0xFFu;
            uint32_t ep   = (ctrl >> 16) & 0x1Fu;
            advanceEventRingUnlocked();

            if (type == TRB_TRANSFER_EVENT) {
                for (size_t i = 0; i < m_deviceCount; ++i) {
                    if (m_devs[i].info.slotId == slot && m_devs[i].info.epInDci == ep) {
                        m_transferEventsCount++;
                        m_devs[i].info.interruptReports++;
#if defined(__x86_64__)
                        __asm__ __volatile__("mfence" ::: "memory");
#endif
                        uint8_t modifiers = s_hidReports[i][0];
                        uint8_t keycode = 0u;
                        for (int k = 2; k < 8; ++k) {
                            if (s_hidReports[i][k] != 0u) { keycode = s_hidReports[i][k]; break; }
                        }
                        queueInterruptInUnlocked(i);

                        if (static_cast<int32_t>(i) != m_primaryKbdDevIdx) break;
                        if (keycode == 0u) { m_lastKeyCode = 0u; break; }
                        if (keycode == m_lastKeyCode) break;
                        m_lastKeyCode = keycode;

                        bool isShift = (modifiers & 0x22u) != 0u;
                        bool isCtrl  = (modifiers & 0x11u) != 0u;
                        releaseLock();

                        if (isCtrl && keycode >= 0x04u && keycode <= 0x1Du) { outChar = static_cast<char>(1 + (keycode - 0x04u)); return true; }
                        if (keycode == 0x2Bu) { outTab = true; outChar = '\t'; return true; }
                        if (keycode == 0x28u) { outEnter = true; outChar = '\r'; return true; }
                        if (keycode == 0x29u) { outEsc = true; outChar = 27; return true; }
                        if (keycode == 0x2Au) { outChar = '\b'; return true; }
                        if (keycode == 0x2Cu) { outChar = ' '; return true; }
                        if (keycode >= 0x04u && keycode <= 0x1Du) {
                            outChar = static_cast<char>((isShift ? 'A' : 'a') + (keycode - 0x04u));
                            return true;
                        }
                        if (keycode >= 0x1Eu && keycode <= 0x26u) {
                            const char shiftNums[] = "!@#$%^&*(";
                            outChar = isShift ? shiftNums[keycode - 0x1Eu] : static_cast<char>('1' + (keycode - 0x1Eu));
                            return true;
                        }
                        if (keycode == 0x27u) { outChar = isShift ? ')' : '0'; return true; }
                        if (keycode == 0x2Du) { outChar = isShift ? '_' : '-'; return true; }
                        if (keycode == 0x2Eu) { outChar = isShift ? '+' : '='; return true; }
                        if (keycode == 0x2Fu) { outChar = isShift ? '{' : '['; return true; }
                        if (keycode == 0x30u) { outChar = isShift ? '}' : ']'; return true; }
                        if (keycode == 0x31u) { outChar = isShift ? '|' : '\\'; return true; }
                        if (keycode == 0x33u) { outChar = isShift ? ':' : ';'; return true; }
                        if (keycode == 0x34u) { outChar = isShift ? '"' : '\''; return true; }
                        if (keycode == 0x35u) { outChar = isShift ? '~' : '`'; return true; }
                        if (keycode == 0x36u) { outChar = isShift ? '<' : ','; return true; }
                        if (keycode == 0x37u) { outChar = isShift ? '>' : '.'; return true; }
                        if (keycode == 0x38u) { outChar = isShift ? '?' : '/'; return true; }
                        return false;
                    }
                }
            }
        }

        releaseLock();
        return false;
    }
};

} // namespace micant::km::xhci_baremetal
