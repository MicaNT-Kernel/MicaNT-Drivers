// ============================================================================
// MicaNT: Freestanding Bare-Metal NT NDIS 6 Miniport/Protocol Engine &
//         AFD (\Device\Afd) Kernel Socket Multiplexor (Milestone 57)
// (include/micant/km/drivers/net/ndis_afd_baremetal.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 Ring-0 networking executive:
//     1. NDIS 6 Miniport & Protocol Binding Layer:
//        - Exposes canonical adapters: ifIndex=1 (Software Loopback 127.0.0.1/8)
//          and ifIndex=2 (Intel 82574L e1000e PCIe MSI Vector 0x43 live DMA)
//        - Implements 6 Ring-0 WDK Ndis* exports (106 -> 112 WDK exports!):
//            NdisRegisterProtocolDriver, NdisDeregisterProtocolDriver,
//            NdisOpenAdapterEx, NdisCloseAdapterEx, NdisSendNetBufferLists,
//            NdisOidRequest (OID_GEN_LINK_STATE, OID_GEN_MAXIMUM_FRAME_SIZE,
//            OID_802_3_CURRENT_ADDRESS, OID_GEN_STATISTICS, OID_GEN_CURRENT_PKT_FILTER)
//        - Ring-0 NDIS/WFP outbound/loopback port-filter callout armed by tcpip.sys
//     2. AFD (\Device\Afd) Unified Socket Engine (32 isolated sockets):
//        - High-speed SMP-safe Loopback (127.0.0.1) TCP 3-way state machine
//          (bind/listen/accept/connect/send/recv/shutdown half-close/EOF) &
//          framed UDP datagrams across threads and isolated hardware CR3s!
//        - Transparent delegation to BareMetalE1000Engine for external IPv4 traffic
//        - Non-blocking (FIONBIO), FIONREAD, SO_REUSEADDR, TCP_NODELAY, SO_RCVTIMEO,
//          SO_SNDBUF/SO_RCVBUF, getsockname/getpeername, multi-socket WSAPoll/select
//        - Automatic zero-leak per-PID socket cleanup on process exit/crash!
//     3. IPv4 Routing Table, ARP Neighbor Cache & Active Socket Table (netstat -ano)
//
// Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/net_stack.hpp"
#include "micant/shared/abi/net_ext.hpp"
#include "micant/km/drivers/net/e1000_baremetal.hpp"

namespace micant::km::net_stack {

using namespace micant::abi;

inline constexpr size_t MAX_AFD_SOCKETS      = 32;
inline constexpr size_t AFD_STREAM_BUF_SIZE  = 4096;
inline constexpr size_t AFD_UDP_QUEUE_DEPTH  = 4;
inline constexpr size_t AFD_UDP_MAX_DGRAM    = 512;
inline constexpr size_t MAX_NDIS_PROTOCOLS   = 8;
inline constexpr size_t MAX_NDIS_BINDINGS    = 16;

struct AfdUdpPacket {
    uint32_t srcIpNet{0u};
    uint16_t srcPortHost{0u};
    uint16_t length{0u};
    uint8_t  data[AFD_UDP_MAX_DGRAM]{};
};

// Static zero-initialized ring buffers in kernel BSS (zero dynamic heap fragmentation!)
alignas(64) static uint8_t      s_afdStreamBuf[MAX_AFD_SOCKETS][AFD_STREAM_BUF_SIZE];
alignas(64) static AfdUdpPacket s_afdUdpQueue[MAX_AFD_SOCKETS][AFD_UDP_QUEUE_DEPTH];

class BareMetalNdisAfdEngine {
public:
    static constexpr uint32_t SOCK_STATE_FREE      = 0u;
    static constexpr uint32_t SOCK_STATE_CREATED   = 1u;
    static constexpr uint32_t SOCK_STATE_BOUND     = 2u;
    static constexpr uint32_t SOCK_STATE_LISTENING = 3u;
    static constexpr uint32_t SOCK_STATE_CONNECTED = 4u;
    static constexpr uint32_t SOCK_STATE_CLOSED    = 5u;

private:
    struct IrqSpinLock {
        volatile uint32_t flag{0};

        uint64_t lockIrqSave() noexcept {
            uint64_t rflags = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(rflags) : : "memory");
#endif
            while (__atomic_exchange_n(&flag, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
                __asm__ __volatile__("pause" : : : "memory");
#endif
            }
            return rflags;
        }

        void unlockIrqRestore(uint64_t rflags) noexcept {
            __atomic_store_n(&flag, 0u, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            if (rflags & (1ULL << 9)) {
                __asm__ __volatile__("sti" : : : "memory");
            }
#else
            (void)rflags;
#endif
        }
    };

    struct ScopedLock {
        IrqSpinLock& lk;
        uint64_t     savedFlags;
        explicit ScopedLock(IrqSpinLock& l) noexcept : lk(l), savedFlags(l.lockIrqSave()) {}
        ~ScopedLock() noexcept { lk.unlockIrqRestore(savedFlags); }
        ScopedLock(const ScopedLock&) = delete;
        ScopedLock& operator=(const ScopedLock&) = delete;
    };

    struct NdisProtocolSlot {
        bool                 inUse{false};
        uint32_t             generation{1u};
        uint32_t             majorVer{6u};
        uint32_t             minorVer{80u};
        void*                protocolContext{nullptr};
        MicaNdisReceiveNblFn receiveHandler{nullptr};
        char                 name[24]{};
    };

    struct NdisBindingSlot {
        bool     inUse{false};
        uint32_t generation{1u};
        uint32_t protocolSlot{0u};
        uint32_t ifIndex{0u};
        void*    bindingContext{nullptr};
    };

    struct AfdSocketSlot {
        bool     inUse{false};
        uint32_t generation{1u};
        uint32_t ownerPid{0u};
        uint32_t addressFamily{MICA_AF_INET};
        uint32_t sockType{MICA_SOCK_STREAM};
        uint32_t protocol{MICA_IPPROTO_TCP};
        uint32_t state{SOCK_STATE_FREE};

        uint32_t localIpNet{0u};
        uint16_t localPortHost{0u};
        uint32_t remoteIpNet{0u};
        uint16_t remotePortHost{0u};

        bool     isLoopback{false};
        bool     ipv6Only{true};
        bool     nonBlocking{false};
        bool     reuseAddr{false};
        bool     tcpNoDelay{false};
        bool     shutRd{false};
        bool     shutWr{false};
        bool     peerClosed{false};
        bool     accepted{false};

        int32_t  peerSlot{-1};
        int32_t  listenSlot{-1};
        uint64_t e1000Handle{0ULL};
        uint64_t boundEventHandle{0ULL};
        uint32_t eventMask{0u};
        uint32_t pendingEvents{0u};

        uint32_t rcvTimeoutMs{5000u};
        uint32_t sndBufSize{16384u};
        uint32_t rcvBufSize{16384u};
        uint32_t lastError{0u};

        // Loopback TCP byte ring
        uint32_t rxHead{0u};
        uint32_t rxCount{0u};

        // Loopback UDP datagram FIFO
        uint32_t udpHead{0u};
        uint32_t udpCount{0u};
    };

    IrqSpinLock      m_lock{};
    NdisProtocolSlot m_protocols[MAX_NDIS_PROTOCOLS]{};
    NdisBindingSlot  m_bindings[MAX_NDIS_BINDINGS]{};
    AfdSocketSlot    m_sockets[MAX_AFD_SOCKETS]{};
    uint16_t         m_nextEphemeralPort{49152u};

    // Ring-0 NDIS/WFP Firewall Port Filter (armed/disarmed by tcpip.sys via NdisOidRequest SET!)
    bool     m_fwArmed{false};
    uint32_t m_fwOwnerProtocolSlot{0xFFFFFFFFu};
    uint16_t m_fwBlockedPort{0u};

    // Telemetry counters
    uint64_t m_totalSocketsCreated{0};
    uint64_t m_totalSocketsClosed{0};
    uint64_t m_totalAutoReclaimed{0};
    uint64_t m_totalLoopbackTcpBytes{0};
    uint64_t m_totalLoopbackUdpPkts{0};
    uint64_t m_totalLoopbackTxPkts{0};
    uint64_t m_totalLoopbackRxPkts{0};
    uint64_t m_totalPollCalls{0};
    uint64_t m_totalNdisSends{0};
    uint64_t m_totalNdisOids{0};
    uint64_t m_totalFirewallBlocked{0};
    uint64_t m_totalWdkNdisCalls{0};

    // Milestone 68 telemetry & Ob Event signal sink
    using EventSignalSinkFn = void (*)(uint32_t ownerPid, uint64_t eventHandle, bool resetOnly) noexcept;
    struct PendingEvSig {
        uint32_t pid{0u};
        uint64_t hEv{0ULL};
        bool     resetOnly{false};
    };
    EventSignalSinkFn m_eventSink{nullptr};
    uint32_t m_ipv6SocketsCreated{0u};
    uint32_t m_ipv6LoopbackBytes{0u};
    uint32_t m_apNetSyscalls{0u};
    uint32_t m_wsaEventSelectBinds{0u};
    uint32_t m_wsaEventsSignaled{0u};
    uint32_t m_wskRegistrations{0u};
    uint32_t m_wskClientsActive{0u};
    uint32_t m_nblAllocations{0u};
    uint32_t m_nblActive{0u};

    void latchEventLocked(AfdSocketSlot& s, uint32_t fdBit, PendingEvSig* outSigs, size_t& sigCount, size_t sigCap) noexcept {
        s.pendingEvents |= fdBit;
        if (s.boundEventHandle != 0ULL && (s.eventMask & fdBit) != 0u && sigCount < sigCap) {
            outSigs[sigCount++] = PendingEvSig{s.ownerPid, s.boundEventHandle, false};
            ++m_wsaEventsSignaled;
        }
    }

    void flushSignalsUnlocked(const PendingEvSig* sigs, size_t sigCount) noexcept {
        EventSignalSinkFn fn = m_eventSink;
        if (!fn) return;
        for (size_t i = 0; i < sigCount; ++i) {
            if (sigs[i].hEv != 0ULL) fn(sigs[i].pid, sigs[i].hEv, sigs[i].resetOnly);
        }
    }

    static inline uint64_t readTsc() noexcept {
#if defined(__x86_64__)
        uint32_t lo = 0, hi = 0;
        __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
        return (static_cast<uint64_t>(hi) << 32) | static_cast<uint64_t>(lo);
#else
        return 0ULL;
#endif
    }

    static inline void copyAscii(char* dst, size_t cap, const char* src) noexcept {
        if (!dst || cap == 0) return;
        size_t i = 0;
        if (src) {
            while (src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
        }
        dst[i] = '\0';
    }

    static inline bool isLoopbackIp(uint32_t ipNet) noexcept {
        return (ipNet & 0xFFu) == 127u;
    }

    static inline uint32_t loopbackIpNet() noexcept {
        return 0x0100007Fu; // 127.0.0.1 in network byte order
    }

    static inline uint64_t makeAfdHandle(uint32_t slot, uint32_t gen) noexcept {
        return MICA_AFD_HANDLE_TAG | (static_cast<uint64_t>(gen & 0xFFFFu) << 8) | static_cast<uint64_t>(slot & 0xFFu);
    }

    static inline bool decodeAfdHandle(uint64_t h, uint32_t& outSlot, uint32_t& outGen) noexcept {
        if ((h & 0xFF000000ULL) != MICA_AFD_HANDLE_TAG) return false;
        outSlot = static_cast<uint32_t>(h & 0xFFu);
        outGen  = static_cast<uint32_t>((h >> 8) & 0xFFFFu);
        return outSlot < MAX_AFD_SOCKETS;
    }

    static inline void* makeProtoHandle(uint32_t slot, uint32_t gen) noexcept {
        uint64_t v = 0x0000004E50000000ULL | (static_cast<uint64_t>(gen & 0xFFFFu) << 8) | static_cast<uint64_t>(slot & 0xFFu);
        return reinterpret_cast<void*>(v);
    }

    static inline bool decodeProtoHandle(void* h, uint32_t& outSlot, uint32_t& outGen) noexcept {
        uint64_t v = reinterpret_cast<uint64_t>(h);
        if ((v & 0xFFFFFFFFFF000000ULL) != 0x0000004E50000000ULL) return false;
        outSlot = static_cast<uint32_t>(v & 0xFFu);
        outGen  = static_cast<uint32_t>((v >> 8) & 0xFFFFu);
        return outSlot < MAX_NDIS_PROTOCOLS;
    }

    static inline void* makeBindHandle(uint32_t slot, uint32_t gen) noexcept {
        uint64_t v = 0x0000004E42000000ULL | (static_cast<uint64_t>(gen & 0xFFFFu) << 8) | static_cast<uint64_t>(slot & 0xFFu);
        return reinterpret_cast<void*>(v);
    }

    static inline bool decodeBindHandle(void* h, uint32_t& outSlot, uint32_t& outGen) noexcept {
        uint64_t v = reinterpret_cast<uint64_t>(h);
        if ((v & 0xFFFFFFFFFF000000ULL) != 0x0000004E42000000ULL) return false;
        outSlot = static_cast<uint32_t>(v & 0xFFu);
        outGen  = static_cast<uint32_t>((v >> 8) & 0xFFFFu);
        return outSlot < MAX_NDIS_BINDINGS;
    }

    AfdSocketSlot* lookupSocketLocked(uint32_t callerPid, uint64_t handle, uint32_t& outSlot) noexcept {
        uint32_t slot = 0u, gen = 0u;
        if (!decodeAfdHandle(handle, slot, gen)) return nullptr;
        auto& s = m_sockets[slot];
        if (!s.inUse || s.generation != gen || s.ownerPid != callerPid) return nullptr;
        outSlot = slot;
        return &s;
    }

    uint16_t allocEphemeralPortLocked(uint32_t sockType) noexcept {
        for (uint32_t tries = 0; tries < 2048u; ++tries) {
            uint16_t cand = m_nextEphemeralPort++;
            if (m_nextEphemeralPort < 49152u) m_nextEphemeralPort = 49152u;
            bool clash = false;
            for (size_t i = 0; i < MAX_AFD_SOCKETS; ++i) {
                if (m_sockets[i].inUse && m_sockets[i].sockType == sockType && m_sockets[i].localPortHost == cand) {
                    clash = true;
                    break;
                }
            }
            if (!clash) return cand;
        }
        return m_nextEphemeralPort++;
    }

    int allocSocketLocked(uint32_t ownerPid, uint32_t sockType, uint32_t proto, uint64_t& outHandle) noexcept {
        for (size_t i = 0; i < MAX_AFD_SOCKETS; ++i) {
            if (!m_sockets[i].inUse) {
                uint32_t nextGen = (m_sockets[i].generation + 1u) & 0xFFFFu;
                if (nextGen == 0u) nextGen = 1u;
                m_sockets[i] = AfdSocketSlot{};
                m_sockets[i].inUse      = true;
                m_sockets[i].generation = nextGen;
                m_sockets[i].ownerPid   = ownerPid;
                m_sockets[i].sockType   = sockType;
                m_sockets[i].protocol   = proto;
                m_sockets[i].state      = SOCK_STATE_CREATED;
                ++m_totalSocketsCreated;
                outHandle = makeAfdHandle(static_cast<uint32_t>(i), nextGen);
                return static_cast<int>(i);
            }
        }
        return -1;
    }

    uint64_t releaseSocketSlotLocked(uint32_t slot, PendingEvSig* outSigs = nullptr, size_t* sigCount = nullptr, size_t sigCap = 0u) noexcept {
        if (slot >= MAX_AFD_SOCKETS || !m_sockets[slot].inUse) return 0ULL;
        auto& s = m_sockets[slot];
        uint64_t extH = s.e1000Handle;
        if (s.peerSlot >= 0 && static_cast<size_t>(s.peerSlot) < MAX_AFD_SOCKETS) {
            auto& p = m_sockets[s.peerSlot];
            if (p.inUse && p.peerSlot == static_cast<int32_t>(slot)) {
                p.peerClosed = true;
                p.peerSlot   = -1;
                if (outSigs && sigCount) latchEventLocked(p, MICA_FD_CLOSE, outSigs, *sigCount, sigCap);
            }
        }
        // If this was a listener, detach any unaccepted pending children cleanly
        if (s.state == SOCK_STATE_LISTENING) {
            for (size_t i = 0; i < MAX_AFD_SOCKETS; ++i) {
                if (m_sockets[i].inUse && m_sockets[i].listenSlot == static_cast<int32_t>(slot) && !m_sockets[i].accepted) {
                    if (m_sockets[i].peerSlot >= 0 && static_cast<size_t>(m_sockets[i].peerSlot) < MAX_AFD_SOCKETS) {
                        auto& cp = m_sockets[m_sockets[i].peerSlot];
                        if (cp.inUse) {
                            cp.peerClosed = true;
                            cp.peerSlot = -1;
                            if (outSigs && sigCount) latchEventLocked(cp, MICA_FD_CLOSE, outSigs, *sigCount, sigCap);
                        }
                    }
                    m_sockets[i].inUse = false;
                    m_sockets[i].state = SOCK_STATE_FREE;
                    ++m_totalSocketsClosed;
                }
            }
        }
        s.inUse            = false;
        s.state            = SOCK_STATE_FREE;
        s.e1000Handle      = 0ULL;
        s.boundEventHandle = 0ULL;
        s.eventMask        = 0u;
        s.pendingEvents    = 0u;
        s.peerSlot         = -1;
        s.listenSlot       = -1;
        ++m_totalSocketsClosed;
        return extH;
    }

    static void closeExternalHandleUnlocked(uint64_t extH) noexcept {
        if (extH == 0ULL) return;
        auto& e1k = micant::km::e1000_baremetal::BareMetalE1000Engine::get();
        if ((extH & micant::km::e1000_baremetal::NET_UDP_HANDLE_TAG) == micant::km::e1000_baremetal::NET_UDP_HANDLE_TAG) {
            (void)e1k.udpClose(extH);
        } else if ((extH & micant::km::e1000_baremetal::NET_SOCKET_HANDLE_TAG) == micant::km::e1000_baremetal::NET_SOCKET_HANDLE_TAG) {
            (void)e1k.tcpClose(extH);
        }
    }

    bool checkFirewallBlockedLocked(uint16_t dstPortHost) noexcept {
        if (m_fwArmed && m_fwBlockedPort != 0u && dstPortHost == m_fwBlockedPort) {
            ++m_totalFirewallBlocked;
            return true;
        }
        return false;
    }

    int16_t computePollReventsLocked(uint32_t slot, int16_t events) const noexcept {
        const auto& s = m_sockets[slot];
        int16_t rev = 0;

        if (s.sockType == MICA_SOCK_STREAM) {
            if (s.state == SOCK_STATE_LISTENING) {
                if ((events & MICA_POLLIN) != 0) {
                    for (size_t i = 0; i < MAX_AFD_SOCKETS; ++i) {
                        if (m_sockets[i].inUse && m_sockets[i].listenSlot == static_cast<int32_t>(slot) &&
                            !m_sockets[i].accepted) {
                            rev |= MICA_POLLRDNORM;
                            break;
                        }
                    }
                }
            } else if (s.state == SOCK_STATE_CONNECTED) {
                if ((events & MICA_POLLIN) != 0) {
                    if (s.rxCount > 0u) rev |= MICA_POLLRDNORM;
                    if (s.peerClosed)   rev |= (MICA_POLLRDNORM | MICA_POLLHUP);
                }
                if (s.peerClosed) {
                    rev |= MICA_POLLHUP;
                }
                if ((events & MICA_POLLOUT) != 0 && !s.shutWr && !s.peerClosed) {
                    if (s.isLoopback && s.peerSlot >= 0 && static_cast<size_t>(s.peerSlot) < MAX_AFD_SOCKETS) {
                        if (m_sockets[s.peerSlot].rxCount < static_cast<uint32_t>(AFD_STREAM_BUF_SIZE)) {
                            rev |= MICA_POLLWRNORM;
                        }
                    } else if (!s.isLoopback) {
                        rev |= MICA_POLLWRNORM;
                    }
                }
            }
        } else if (s.sockType == MICA_SOCK_DGRAM) {
            if ((events & MICA_POLLIN) != 0 && s.udpCount > 0u) {
                rev |= MICA_POLLRDNORM;
            }
            if ((events & MICA_POLLOUT) != 0 && !s.shutWr) {
                rev |= MICA_POLLWRNORM;
            }
        }
        return rev;
    }

public:
    static BareMetalNdisAfdEngine& get() noexcept {
        static BareMetalNdisAfdEngine s_instance;
        return s_instance;
    }

    static inline bool isAfdHandle(uint64_t h) noexcept {
        return (h & 0xFF000000ULL) == MICA_AFD_HANDLE_TAG;
    }

    void setEventSignalSink(EventSignalSinkFn fn) noexcept { m_eventSink = fn; }
    void noteApNetSyscall() noexcept { __atomic_fetch_add(&m_apNetSyscalls, 1u, __ATOMIC_RELAXED); }
    void noteWskRegister() noexcept { ScopedLock g(m_lock); ++m_wskRegistrations; ++m_wskClientsActive; }
    void noteWskDeregister() noexcept { ScopedLock g(m_lock); if (m_wskClientsActive > 0u) --m_wskClientsActive; }
    void noteNblAlloc() noexcept { ScopedLock g(m_lock); ++m_nblAllocations; ++m_nblActive; }
    void noteNblFree() noexcept { ScopedLock g(m_lock); if (m_nblActive > 0u) --m_nblActive; }

    void getNet68Telemetry(uint32_t wdkExportsTotal, MicaNet68Telemetry& out) noexcept {
        ScopedLock g(m_lock);
        out = MicaNet68Telemetry{};
        out.magic              = MICA_NET68_MAGIC;
        out.ipv6SocketsCreated = m_ipv6SocketsCreated;
        for (size_t i = 0; i < MAX_AFD_SOCKETS; ++i) {
            if (m_sockets[i].inUse && m_sockets[i].addressFamily == MICA_AF_INET6) ++out.ipv6SocketsActive;
        }
        out.ipv6LoopbackBytes   = m_ipv6LoopbackBytes;
        out.apNetSyscalls       = __atomic_load_n(&m_apNetSyscalls, __ATOMIC_RELAXED);
        out.wsaEventSelectBinds = m_wsaEventSelectBinds;
        out.wsaEventsSignaled   = m_wsaEventsSignaled;
        out.wskRegistrations    = m_wskRegistrations;
        out.wskClientsActive    = m_wskClientsActive;
        out.nblAllocations      = m_nblAllocations;
        out.nblActive           = m_nblActive;
        out.wdkExportCount      = wdkExportsTotal;
    }

    // Automatic zero-leak cleanup invoked on NtTerminateProcess / crash isolation!
    void cleanupProcessSockets(uint32_t dyingPid) noexcept {
        uint64_t extToClose[MAX_AFD_SOCKETS]{};
        size_t extCount = 0;
        {
            ScopedLock g(m_lock);
            for (size_t i = 0; i < MAX_AFD_SOCKETS; ++i) {
                if (m_sockets[i].inUse && m_sockets[i].ownerPid == dyingPid) {
                    uint64_t eh = releaseSocketSlotLocked(static_cast<uint32_t>(i));
                    ++m_totalAutoReclaimed;
                    if (eh != 0ULL && extCount < MAX_AFD_SOCKETS) {
                        extToClose[extCount++] = eh;
                    }
                }
            }
        }
        for (size_t i = 0; i < extCount; ++i) {
            closeExternalHandleUnlocked(extToClose[i]);
        }
    }

    // ========================================================================
    // SSN 0xE1: Unified AFD Socket Control Plane (Loopback + e1000e External)
    // ========================================================================
    uint32_t socketOp(
        uint32_t callerPid,
        MicaAfdOpReq& req,
        void* kernelIoBuf,
        uint32_t kernelIoCap
    ) noexcept {
        req.outWsaError = MICA_WSA_OK;
        req.outBytes    = 0;

        switch (req.op) {
            case MICA_AFD_OP_SOCKET: {
                uint32_t stype = req.arg1;
                uint32_t proto = req.arg2;
                uint32_t af    = (req.reserved == MICA_AF_INET6) ? MICA_AF_INET6 : MICA_AF_INET;
                if (stype != MICA_SOCK_STREAM && stype != MICA_SOCK_DGRAM) {
                    req.outWsaError = MICA_WSAEINVAL;
                    return 0xC000000Du;
                }
                if (proto == 0u) proto = (stype == MICA_SOCK_STREAM) ? MICA_IPPROTO_TCP : MICA_IPPROTO_UDP;
                ScopedLock g(m_lock);
                uint64_t h = 0ULL;
                int sIdx = allocSocketLocked(callerPid, stype, proto, h);
                if (sIdx < 0) {
                    req.outWsaError = MICA_WSAEMFILE;
                    return 0xC000009Au;
                }
                m_sockets[sIdx].addressFamily = af;
                if (af == MICA_AF_INET6) ++m_ipv6SocketsCreated;
                req.outSocketHandle = h;
                return 0u;
            }

            case MICA_AFD_OP_BIND: {
                ScopedLock g(m_lock);
                uint32_t slot = 0u;
                auto* s = lookupSocketLocked(callerPid, req.socketHandle, slot);
                if (!s) { req.outWsaError = MICA_WSAENOTSOCK; return 0xC0000008u; }
                if (s->state != SOCK_STATE_CREATED) { req.outWsaError = MICA_WSAEINVAL; return 0xC000000Du; }

                uint16_t port = req.portHost;
                if (port == 0u) {
                    port = allocEphemeralPortLocked(s->sockType);
                } else {
                    for (size_t i = 0; i < MAX_AFD_SOCKETS; ++i) {
                        if (i == slot || !m_sockets[i].inUse) continue;
                        if (m_sockets[i].sockType == s->sockType &&
                            m_sockets[i].addressFamily == s->addressFamily &&
                            m_sockets[i].localPortHost == port &&
                            (m_sockets[i].state == SOCK_STATE_BOUND || m_sockets[i].state == SOCK_STATE_LISTENING)) {
                            if (!s->reuseAddr || !m_sockets[i].reuseAddr) {
                                req.outWsaError = MICA_WSAEADDRINUSE;
                                return 0xC0000022u;
                            }
                        }
                    }
                }
                s->localIpNet    = (s->addressFamily == MICA_AF_INET6 || req.ipv4Net == 0u) ? loopbackIpNet() : req.ipv4Net;
                s->localPortHost = port;
                s->isLoopback    = (s->addressFamily == MICA_AF_INET6 || req.ipv4Net == 0u || isLoopbackIp(req.ipv4Net));
                s->state         = SOCK_STATE_BOUND;
                req.outIpv4Net   = s->localIpNet;
                req.outPortHost  = port;
                req.reserved     = s->addressFamily;
                return 0u;
            }

            case MICA_AFD_OP_LISTEN: {
                uint64_t needExtBindPort = 0ULL;
                uint32_t slot = 0u;
                {
                    ScopedLock g(m_lock);
                    auto* s = lookupSocketLocked(callerPid, req.socketHandle, slot);
                    if (!s) { req.outWsaError = MICA_WSAENOTSOCK; return 0xC0000008u; }
                    if (s->sockType != MICA_SOCK_STREAM) { req.outWsaError = MICA_WSAEOPNOTSUPP; return 0xC000000Du; }
                    if (s->state != SOCK_STATE_BOUND || s->localPortHost == 0u) { req.outWsaError = MICA_WSAEINVAL; return 0xC000000Du; }
                    s->state = SOCK_STATE_LISTENING;
                    if (!s->isLoopback && s->e1000Handle == 0ULL) {
                        needExtBindPort = s->localPortHost;
                    }
                }
                if (needExtBindPort != 0ULL) {
                    auto& e1k = micant::km::e1000_baremetal::BareMetalE1000Engine::get();
                    uint64_t eh = e1k.createTcpSocket();
                    if (eh != 0ULL && e1k.tcpBind(eh, static_cast<uint16_t>(needExtBindPort)) && e1k.tcpListen(eh, req.arg1 ? req.arg1 : 8u)) {
                        ScopedLock g(m_lock);
                        if (m_sockets[slot].inUse && m_sockets[slot].ownerPid == callerPid) {
                            m_sockets[slot].e1000Handle = eh;
                        } else {
                            closeExternalHandleUnlocked(eh);
                        }
                    } else if (eh != 0ULL) {
                        closeExternalHandleUnlocked(eh);
                    }
                }
                return 0u;
            }

            case MICA_AFD_OP_ACCEPT: {
                uint64_t extListenH = 0ULL;
                uint32_t listenSlot = 0u;
                {
                    ScopedLock g(m_lock);
                    auto* ls = lookupSocketLocked(callerPid, req.socketHandle, listenSlot);
                    if (!ls) { req.outWsaError = MICA_WSAENOTSOCK; return 0xC0000008u; }
                    if (ls->state != SOCK_STATE_LISTENING) { req.outWsaError = MICA_WSAEINVAL; return 0xC000000Du; }

                    // 1. Check pending loopback accepted children first!
                    for (size_t i = 0; i < MAX_AFD_SOCKETS; ++i) {
                        auto& c = m_sockets[i];
                        if (c.inUse && c.listenSlot == static_cast<int32_t>(listenSlot) && !c.accepted) {
                            c.accepted        = true;
                            c.ownerPid        = callerPid;
                            req.outSocketHandle = makeAfdHandle(static_cast<uint32_t>(i), c.generation);
                            req.outIpv4Net    = c.remoteIpNet;
                            req.outPortHost   = c.remotePortHost;
                            req.reserved      = c.addressFamily;
                            return 0u;
                        }
                    }
                    extListenH = ls->e1000Handle;
                }
                // 2. If bound to external e1000e listener, check non-blocking e1000e accept
                if (extListenH != 0ULL) {
                    uint32_t peerIp = 0u;
                    uint16_t peerPort = 0u;
                    uint64_t extChild = micant::km::e1000_baremetal::BareMetalE1000Engine::get().tcpAcceptNonBlocking(
                        extListenH, peerIp, peerPort);
                    if (extChild != 0ULL) {
                        ScopedLock g(m_lock);
                        uint64_t newH = 0ULL;
                        int cs = allocSocketLocked(callerPid, MICA_SOCK_STREAM, MICA_IPPROTO_TCP, newH);
                        if (cs < 0) {
                            closeExternalHandleUnlocked(extChild);
                            req.outWsaError = MICA_WSAEMFILE;
                            return 0xC000009Au;
                        }
                        m_sockets[cs].state          = SOCK_STATE_CONNECTED;
                        m_sockets[cs].isLoopback     = false;
                        m_sockets[cs].e1000Handle    = extChild;
                        m_sockets[cs].remoteIpNet    = peerIp;
                        m_sockets[cs].remotePortHost = peerPort;
                        m_sockets[cs].localIpNet     = micant::km::e1000_baremetal::BareMetalE1000Engine::get().getLocalIp();
                        m_sockets[cs].localPortHost  = m_sockets[listenSlot].localPortHost;
                        req.outSocketHandle          = newH;
                        req.outIpv4Net               = peerIp;
                        req.outPortHost              = peerPort;
                        return 0u;
                    }
                }
                req.outWsaError = MICA_WSAEWOULDBLOCK;
                return 0x00000103u; // STATUS_PENDING (ws2_32 yields if blocking, returns WSAEWOULDBLOCK if non-blocking!)
            }

            case MICA_AFD_OP_CONNECT: {
                uint32_t dstIp = req.ipv4Net;
                uint16_t dstPort = req.portHost;
                if (dstPort == 0u) { req.outWsaError = MICA_WSAEINVAL; return 0xC000000Du; }

                uint32_t slot = 0u;
                bool doExternal = false;
                PendingEvSig sigs[2]{};
                size_t sigCount = 0u;
                {
                    ScopedLock g(m_lock);
                    auto* s = lookupSocketLocked(callerPid, req.socketHandle, slot);
                    if (!s) { req.outWsaError = MICA_WSAENOTSOCK; return 0xC0000008u; }
                    if (s->sockType != MICA_SOCK_STREAM) { req.outWsaError = MICA_WSAEOPNOTSUPP; return 0xC000000Du; }
                    if (s->state == SOCK_STATE_CONNECTED) { req.outWsaError = MICA_WSAEISCONN; return 0xC000000Du; }

                    // Ring-0 tcpip.sys NDIS/WFP Firewall Callout enforcement!
                    if (checkFirewallBlockedLocked(dstPort)) {
                        req.outWsaError = MICA_WSAEACCES;
                        return 0xC0000022u;
                    }

                    uint32_t localNicIp = micant::km::e1000_baremetal::BareMetalE1000Engine::get().getLocalIp();
                    bool localTarget = (s->addressFamily == MICA_AF_INET6) || isLoopbackIp(dstIp) ||
                                       (localNicIp != 0u && dstIp == localNicIp);
                    if (localTarget) {
                        int listenerIdx = -1;
                        for (size_t i = 0; i < MAX_AFD_SOCKETS; ++i) {
                            if (m_sockets[i].inUse && m_sockets[i].sockType == MICA_SOCK_STREAM &&
                                m_sockets[i].state == SOCK_STATE_LISTENING &&
                                m_sockets[i].localPortHost == dstPort &&
                                (m_sockets[i].addressFamily == s->addressFamily ||
                                 (m_sockets[i].addressFamily == MICA_AF_INET6 && !m_sockets[i].ipv6Only))) {
                                listenerIdx = static_cast<int>(i);
                                break;
                            }
                        }
                        if (listenerIdx < 0) {
                            req.outWsaError = MICA_WSAECONNREFUSED;
                            return 0xC0000236u;
                        }
                        // Allocate server-side accepted peer socket in listener's accept queue!
                        uint64_t srvDummyH = 0ULL;
                        int srvSlot = allocSocketLocked(m_sockets[listenerIdx].ownerPid, MICA_SOCK_STREAM, MICA_IPPROTO_TCP, srvDummyH);
                        if (srvSlot < 0) {
                            req.outWsaError = MICA_WSAENOBUFS;
                            return 0xC000009Au;
                        }
                        if (s->localPortHost == 0u) {
                            s->localPortHost = allocEphemeralPortLocked(MICA_SOCK_STREAM);
                        }
                        s->localIpNet     = loopbackIpNet();
                        s->remoteIpNet    = loopbackIpNet();
                        s->remotePortHost = dstPort;
                        s->isLoopback     = true;
                        s->state          = SOCK_STATE_CONNECTED;
                        s->peerSlot       = srvSlot;
                        s->peerClosed     = false;

                        auto& srv = m_sockets[srvSlot];
                        srv.addressFamily  = m_sockets[listenerIdx].addressFamily;
                        srv.localIpNet     = loopbackIpNet();
                        srv.localPortHost  = dstPort;
                        srv.remoteIpNet    = loopbackIpNet();
                        srv.remotePortHost = s->localPortHost;
                        srv.isLoopback     = true;
                        srv.state          = SOCK_STATE_CONNECTED;
                        srv.peerSlot       = static_cast<int32_t>(slot);
                        srv.listenSlot     = listenerIdx;
                        srv.accepted       = false;
                        srv.peerClosed     = false;
                        if (srv.addressFamily == MICA_AF_INET6) ++m_ipv6SocketsCreated;

                        latchEventLocked(m_sockets[listenerIdx], MICA_FD_ACCEPT, sigs, sigCount, 2u);
                        latchEventLocked(*s, MICA_FD_CONNECT | MICA_FD_WRITE, sigs, sigCount, 2u);

                        ++m_totalLoopbackTxPkts;
                        ++m_totalLoopbackRxPkts;
                    } else {
                        doExternal = true;
                    }
                }
                if (!doExternal) {
                    flushSignalsUnlocked(sigs, sigCount);
                    return 0u;
                }

                if (doExternal) {
                    auto& e1k = micant::km::e1000_baremetal::BareMetalE1000Engine::get();
                    uint64_t eh = e1k.createTcpSocket();
                    if (eh == 0ULL) { req.outWsaError = MICA_WSAENOBUFS; return 0xC000009Au; }
                    if (!e1k.tcpConnect(eh, dstIp, dstPort)) {
                        closeExternalHandleUnlocked(eh);
                        req.outWsaError = MICA_WSAECONNREFUSED;
                        return 0xC0000236u;
                    }
                    ScopedLock g(m_lock);
                    if (m_sockets[slot].inUse && m_sockets[slot].ownerPid == callerPid) {
                        m_sockets[slot].e1000Handle    = eh;
                        m_sockets[slot].isLoopback     = false;
                        m_sockets[slot].state          = SOCK_STATE_CONNECTED;
                        m_sockets[slot].localIpNet     = e1k.getLocalIp();
                        m_sockets[slot].remoteIpNet    = dstIp;
                        m_sockets[slot].remotePortHost = dstPort;
                        return 0u;
                    }
                    closeExternalHandleUnlocked(eh);
                    req.outWsaError = MICA_WSAENOTSOCK;
                    return 0xC0000008u;
                }
                return 0u;
            }

            case MICA_AFD_OP_SEND: {
                if (!kernelIoBuf && req.bufLen > 0u) { req.outWsaError = MICA_WSAEFAULT; return 0xC0000005u; }
                uint32_t toSend = (req.bufLen <= kernelIoCap) ? req.bufLen : kernelIoCap;
                uint64_t extH = 0ULL;
                PendingEvSig sigs[2]{};
                size_t sigCount = 0u;
                bool sentLocal = false;
                {
                    ScopedLock g(m_lock);
                    uint32_t slot = 0u;
                    auto* s = lookupSocketLocked(callerPid, req.socketHandle, slot);
                    if (!s) { req.outWsaError = MICA_WSAENOTSOCK; return 0xC0000008u; }
                    if (s->state != SOCK_STATE_CONNECTED) { req.outWsaError = MICA_WSAENOTCONN; return 0xC000000Du; }
                    if (s->shutWr) { req.outWsaError = MICA_WSAESHUTDOWN; return 0xC0000022u; }
                    if (s->isLoopback) {
                        if (s->peerClosed || s->peerSlot < 0 || static_cast<size_t>(s->peerSlot) >= MAX_AFD_SOCKETS ||
                            !m_sockets[s->peerSlot].inUse) {
                            req.outWsaError = MICA_WSAECONNRESET;
                            return 0xC000020Du;
                        }
                        auto& peer = m_sockets[s->peerSlot];
                        if (peer.shutRd) { req.outWsaError = MICA_WSAECONNRESET; return 0xC000020Du; }
                        uint32_t space = static_cast<uint32_t>(AFD_STREAM_BUF_SIZE) - peer.rxCount;
                        if (space == 0u && toSend > 0u) {
                            req.outWsaError = MICA_WSAEWOULDBLOCK;
                            return 0x00000103u;
                        }
                        uint32_t n = (toSend < space) ? toSend : space;
                        const auto* src = static_cast<const uint8_t*>(kernelIoBuf);
                        uint32_t writePos = (peer.rxHead + peer.rxCount) % static_cast<uint32_t>(AFD_STREAM_BUF_SIZE);
                        for (uint32_t i = 0; i < n; ++i) {
                            s_afdStreamBuf[s->peerSlot][writePos] = src[i];
                            writePos = (writePos + 1u) % static_cast<uint32_t>(AFD_STREAM_BUF_SIZE);
                        }
                        peer.rxCount += n;
                        m_totalLoopbackTcpBytes += n;
                        if (s->addressFamily == MICA_AF_INET6 || peer.addressFamily == MICA_AF_INET6) {
                            m_ipv6LoopbackBytes += n;
                        }
                        ++m_totalLoopbackTxPkts;
                        ++m_totalLoopbackRxPkts;
                        if (n > 0u) latchEventLocked(peer, MICA_FD_READ, sigs, sigCount, 2u);
                        req.outBytes = static_cast<int32_t>(n);
                        sentLocal = true;
                    } else {
                        extH = s->e1000Handle;
                    }
                }
                if (sentLocal) {
                    flushSignalsUnlocked(sigs, sigCount);
                    return 0u;
                }
                if (extH != 0ULL) {
                    int32_t sent = micant::km::e1000_baremetal::BareMetalE1000Engine::get().tcpSend(extH, kernelIoBuf, toSend);
                    if (sent < 0) { req.outWsaError = MICA_WSAECONNRESET; return 0xC0000001u; }
                    req.outBytes = sent;
                    return 0u;
                }
                req.outWsaError = MICA_WSAENOTCONN;
                return 0xC000000Du;
            }

            case MICA_AFD_OP_RECV: {
                if (!kernelIoBuf || req.bufLen == 0u) { req.outWsaError = MICA_WSAEINVAL; return 0xC000000Du; }
                uint32_t cap = (req.bufLen <= kernelIoCap) ? req.bufLen : kernelIoCap;
                uint64_t extH = 0ULL;
                {
                    ScopedLock g(m_lock);
                    uint32_t slot = 0u;
                    auto* s = lookupSocketLocked(callerPid, req.socketHandle, slot);
                    if (!s) { req.outWsaError = MICA_WSAENOTSOCK; return 0xC0000008u; }
                    if (s->state != SOCK_STATE_CONNECTED) { req.outWsaError = MICA_WSAENOTCONN; return 0xC000000Du; }
                    if (s->isLoopback) {
                        if (s->rxCount > 0u) {
                            uint32_t n = (cap < s->rxCount) ? cap : s->rxCount;
                            auto* dst = static_cast<uint8_t*>(kernelIoBuf);
                            for (uint32_t i = 0; i < n; ++i) {
                                dst[i] = s_afdStreamBuf[slot][s->rxHead];
                                s->rxHead = (s->rxHead + 1u) % static_cast<uint32_t>(AFD_STREAM_BUF_SIZE);
                            }
                            s->rxCount -= n;
                            req.outBytes = static_cast<int32_t>(n);
                            return 0u;
                        }
                        if (s->peerClosed || s->shutRd) {
                            req.outBytes = 0; // Clean TCP EOF!
                            return 0u;
                        }
                        req.outWsaError = MICA_WSAEWOULDBLOCK;
                        return 0x00000103u;
                    }
                    extH = s->e1000Handle;
                }
                if (extH != 0ULL) {
                    int32_t got = micant::km::e1000_baremetal::BareMetalE1000Engine::get().tcpRecv(extH, kernelIoBuf, cap);
                    if (got < 0) { req.outWsaError = MICA_WSAECONNRESET; return 0xC0000001u; }
                    req.outBytes = got;
                    return 0u;
                }
                req.outWsaError = MICA_WSAENOTCONN;
                return 0xC000000Du;
            }

            case MICA_AFD_OP_SENDTO: {
                if (!kernelIoBuf && req.bufLen > 0u) { req.outWsaError = MICA_WSAEFAULT; return 0xC0000005u; }
                uint32_t toSend = (req.bufLen <= kernelIoCap) ? req.bufLen : kernelIoCap;
                if (req.portHost == 0u) { req.outWsaError = MICA_WSAEINVAL; return 0xC000000Du; }
                uint64_t extH = 0ULL;
                uint32_t slot = 0u;
                bool doExternal = false;
                PendingEvSig sigs[2]{};
                size_t sigCount = 0u;
                {
                    ScopedLock g(m_lock);
                    auto* s = lookupSocketLocked(callerPid, req.socketHandle, slot);
                    if (!s) { req.outWsaError = MICA_WSAENOTSOCK; return 0xC0000008u; }
                    if (s->sockType != MICA_SOCK_DGRAM) { req.outWsaError = MICA_WSAEOPNOTSUPP; return 0xC000000Du; }
                    if (checkFirewallBlockedLocked(req.portHost)) {
                        req.outWsaError = MICA_WSAEACCES;
                        return 0xC0000022u;
                    }
                    if (s->localPortHost == 0u) {
                        s->localPortHost = allocEphemeralPortLocked(MICA_SOCK_DGRAM);
                        s->localIpNet    = loopbackIpNet();
                    }
                    if (s->addressFamily == MICA_AF_INET6 || isLoopbackIp(req.ipv4Net)) {
                        if (toSend > AFD_UDP_MAX_DGRAM) { req.outWsaError = MICA_WSAEMSGSIZE; return 0xC000000Du; }
                        // Deliver to matching bound UDP receiver (matching address family & port)
                        for (size_t i = 0; i < MAX_AFD_SOCKETS; ++i) {
                            auto& dst = m_sockets[i];
                            if (dst.inUse && dst.sockType == MICA_SOCK_DGRAM &&
                                dst.addressFamily == s->addressFamily &&
                                dst.localPortHost == req.portHost) {
                                if (dst.udpCount < AFD_UDP_QUEUE_DEPTH) {
                                    uint32_t qIdx = (dst.udpHead + dst.udpCount) % static_cast<uint32_t>(AFD_UDP_QUEUE_DEPTH);
                                    auto& pkt = s_afdUdpQueue[i][qIdx];
                                    pkt.srcIpNet    = loopbackIpNet();
                                    pkt.srcPortHost = s->localPortHost;
                                    pkt.length      = static_cast<uint16_t>(toSend);
                                    if (toSend > 0u) std::memcpy(pkt.data, kernelIoBuf, toSend);
                                    ++dst.udpCount;
                                    latchEventLocked(dst, MICA_FD_READ, sigs, sigCount, 2u);
                                }
                                break;
                            }
                        }
                        if (s->addressFamily == MICA_AF_INET6) m_ipv6LoopbackBytes += toSend;
                        ++m_totalLoopbackUdpPkts;
                        ++m_totalLoopbackTxPkts;
                        ++m_totalLoopbackRxPkts;
                        req.outBytes = static_cast<int32_t>(toSend);
                    } else {
                        extH = s->e1000Handle;
                        doExternal = true;
                    }
                }
                if (!doExternal) {
                    flushSignalsUnlocked(sigs, sigCount);
                    return 0u;
                }
                if (doExternal) {
                    auto& e1k = micant::km::e1000_baremetal::BareMetalE1000Engine::get();
                    if (extH == 0ULL) {
                        extH = e1k.createUdpSocket();
                        if (extH == 0ULL) { req.outWsaError = MICA_WSAENOBUFS; return 0xC000009Au; }
                        ScopedLock g(m_lock);
                        if (m_sockets[slot].inUse && m_sockets[slot].ownerPid == callerPid) {
                            m_sockets[slot].e1000Handle = extH;
                            m_sockets[slot].isLoopback  = false;
                        }
                    }
                    int32_t sent = e1k.udpSendTo(extH, req.ipv4Net, req.portHost, kernelIoBuf, toSend);
                    if (sent < 0) { req.outWsaError = MICA_WSAENETUNREACH; return 0xC0000001u; }
                    req.outBytes = sent;
                    return 0u;
                }
                return 0u;
            }

            case MICA_AFD_OP_RECVFROM: {
                if (!kernelIoBuf || req.bufLen == 0u) { req.outWsaError = MICA_WSAEINVAL; return 0xC000000Du; }
                uint32_t cap = (req.bufLen <= kernelIoCap) ? req.bufLen : kernelIoCap;
                uint64_t extH = 0ULL;
                {
                    ScopedLock g(m_lock);
                    uint32_t slot = 0u;
                    auto* s = lookupSocketLocked(callerPid, req.socketHandle, slot);
                    if (!s) { req.outWsaError = MICA_WSAENOTSOCK; return 0xC0000008u; }
                    if (s->sockType != MICA_SOCK_DGRAM) { req.outWsaError = MICA_WSAEOPNOTSUPP; return 0xC000000Du; }
                    if (s->udpCount > 0u) {
                        const auto& pkt = s_afdUdpQueue[slot][s->udpHead];
                        uint32_t n = (cap < pkt.length) ? cap : pkt.length;
                        if (n > 0u) std::memcpy(kernelIoBuf, pkt.data, n);
                        req.outIpv4Net  = pkt.srcIpNet;
                        req.outPortHost = pkt.srcPortHost;
                        req.outBytes    = static_cast<int32_t>(n);
                        req.reserved    = s->addressFamily;
                        s->udpHead = (s->udpHead + 1u) % static_cast<uint32_t>(AFD_UDP_QUEUE_DEPTH);
                        --s->udpCount;
                        return 0u;
                    }
                    extH = s->e1000Handle;
                }
                if (extH != 0ULL) {
                    uint32_t srcIp = 0u; uint16_t srcPort = 0u;
                    int32_t got = micant::km::e1000_baremetal::BareMetalE1000Engine::get().udpRecvFrom(
                        extH, kernelIoBuf, cap, srcIp, srcPort);
                    if (got >= 0) {
                        req.outIpv4Net  = srcIp;
                        req.outPortHost = srcPort;
                        req.outBytes    = got;
                        return 0u;
                    }
                }
                req.outWsaError = MICA_WSAEWOULDBLOCK;
                return 0x00000103u;
            }

            case MICA_AFD_OP_SHUTDOWN: {
                PendingEvSig sigs[2]{};
                size_t sigCount = 0u;
                {
                    ScopedLock g(m_lock);
                    uint32_t slot = 0u;
                    auto* s = lookupSocketLocked(callerPid, req.socketHandle, slot);
                    if (!s) { req.outWsaError = MICA_WSAENOTSOCK; return 0xC0000008u; }
                    uint32_t how = req.arg1;
                    if (how == MICA_SD_RECEIVE || how == MICA_SD_BOTH) s->shutRd = true;
                    if (how == MICA_SD_SEND || how == MICA_SD_BOTH) {
                        s->shutWr = true;
                        if (s->peerSlot >= 0 && static_cast<size_t>(s->peerSlot) < MAX_AFD_SOCKETS) {
                            auto& p = m_sockets[s->peerSlot];
                            if (p.inUse && p.peerSlot == static_cast<int32_t>(slot)) {
                                p.peerClosed = true;
                                latchEventLocked(p, MICA_FD_CLOSE, sigs, sigCount, 2u);
                            }
                        }
                    }
                }
                flushSignalsUnlocked(sigs, sigCount);
                return 0u;
            }

            case MICA_AFD_OP_CLOSE: {
                uint64_t extH = 0ULL;
                PendingEvSig sigs[4]{};
                size_t sigCount = 0u;
                {
                    ScopedLock g(m_lock);
                    uint32_t slot = 0u;
                    auto* s = lookupSocketLocked(callerPid, req.socketHandle, slot);
                    if (!s) { req.outWsaError = MICA_WSAENOTSOCK; return 0xC0000008u; }
                    extH = releaseSocketSlotLocked(slot, sigs, &sigCount, 4u);
                }
                flushSignalsUnlocked(sigs, sigCount);
                closeExternalHandleUnlocked(extH);
                return 0u;
            }

            case MICA_AFD_OP_IOCTL: {
                ScopedLock g(m_lock);
                uint32_t slot = 0u;
                auto* s = lookupSocketLocked(callerPid, req.socketHandle, slot);
                if (!s) { req.outWsaError = MICA_WSAENOTSOCK; return 0xC0000008u; }
                if (req.arg1 == MICA_FIONBIO) {
                    s->nonBlocking = (req.optVal != 0u);
                    req.outOptVal  = s->nonBlocking ? 1u : 0u;
                    return 0u;
                }
                if (req.arg1 == MICA_FIONREAD) {
                    if (s->sockType == MICA_SOCK_STREAM) {
                        req.outOptVal = s->rxCount;
                    } else {
                        req.outOptVal = (s->udpCount > 0u) ? s_afdUdpQueue[slot][s->udpHead].length : 0u;
                    }
                    return 0u;
                }
                req.outWsaError = MICA_WSAEINVAL;
                return 0xC000000Du;
            }

            case MICA_AFD_OP_SETSOCKOPT: {
                ScopedLock g(m_lock);
                uint32_t slot = 0u;
                auto* s = lookupSocketLocked(callerPid, req.socketHandle, slot);
                if (!s) { req.outWsaError = MICA_WSAENOTSOCK; return 0xC0000008u; }
                if (req.arg1 == MICA_SOL_SOCKET) {
                    if (req.arg2 == MICA_SO_REUSEADDR)     { s->reuseAddr = (req.optVal != 0u); return 0u; }
                    if (req.arg2 == MICA_SO_SNDBUF)        { s->sndBufSize = req.optVal ? req.optVal : 4096u; return 0u; }
                    if (req.arg2 == MICA_SO_RCVBUF)        { s->rcvBufSize = req.optVal ? req.optVal : 4096u; return 0u; }
                    if (req.arg2 == MICA_SO_RCVTIMEO)      { s->rcvTimeoutMs = req.optVal; return 0u; }
                } else if (req.arg1 == MICA_IPPROTO_TCP) {
                    if (req.arg2 == MICA_TCP_NODELAY)      { s->tcpNoDelay = (req.optVal != 0u); return 0u; }
                } else if (req.arg1 == MICA_IPPROTO_IPV6) {
                    if (req.arg2 == MICA_IPV6_V6ONLY)      { s->ipv6Only = (req.optVal != 0u); return 0u; }
                }
                req.outWsaError = MICA_WSAEINVAL;
                return 0xC000000Du;
            }

            case MICA_AFD_OP_GETSOCKOPT: {
                ScopedLock g(m_lock);
                uint32_t slot = 0u;
                auto* s = lookupSocketLocked(callerPid, req.socketHandle, slot);
                if (!s) { req.outWsaError = MICA_WSAENOTSOCK; return 0xC0000008u; }
                if (req.arg1 == MICA_SOL_SOCKET) {
                    if (req.arg2 == MICA_SO_REUSEADDR)     { req.outOptVal = s->reuseAddr ? 1u : 0u; return 0u; }
                    if (req.arg2 == MICA_SO_SNDBUF)        { req.outOptVal = s->sndBufSize; return 0u; }
                    if (req.arg2 == MICA_SO_RCVBUF)        { req.outOptVal = s->rcvBufSize; return 0u; }
                    if (req.arg2 == MICA_SO_RCVTIMEO)      { req.outOptVal = s->rcvTimeoutMs; return 0u; }
                    if (req.arg2 == MICA_SO_ERROR)         { req.outOptVal = s->lastError; s->lastError = 0u; return 0u; }
                    if (req.arg2 == MICA_SO_TYPE)          { req.outOptVal = s->sockType; return 0u; }
                    if (req.arg2 == MICA_FIONBIO)          { req.outOptVal = s->nonBlocking ? 1u : 0u; return 0u; }
                } else if (req.arg1 == MICA_IPPROTO_TCP) {
                    if (req.arg2 == MICA_TCP_NODELAY)      { req.outOptVal = s->tcpNoDelay ? 1u : 0u; return 0u; }
                } else if (req.arg1 == MICA_IPPROTO_IPV6) {
                    if (req.arg2 == MICA_IPV6_V6ONLY)      { req.outOptVal = s->ipv6Only ? 1u : 0u; return 0u; }
                }
                req.outWsaError = MICA_WSAEINVAL;
                return 0xC000000Du;
            }

            case MICA_AFD_OP_GETSOCKNAME: {
                ScopedLock g(m_lock);
                uint32_t slot = 0u;
                auto* s = lookupSocketLocked(callerPid, req.socketHandle, slot);
                if (!s) { req.outWsaError = MICA_WSAENOTSOCK; return 0xC0000008u; }
                req.outIpv4Net  = s->localIpNet;
                req.outPortHost = s->localPortHost;
                req.reserved    = s->addressFamily;
                return 0u;
            }

            case MICA_AFD_OP_GETPEERNAME: {
                ScopedLock g(m_lock);
                uint32_t slot = 0u;
                auto* s = lookupSocketLocked(callerPid, req.socketHandle, slot);
                if (!s) { req.outWsaError = MICA_WSAENOTSOCK; return 0xC0000008u; }
                if (s->state != SOCK_STATE_CONNECTED) { req.outWsaError = MICA_WSAENOTCONN; return 0xC000000Du; }
                req.outIpv4Net  = s->remoteIpNet;
                req.outPortHost = s->remotePortHost;
                req.reserved    = s->addressFamily;
                return 0u;
            }

            case MICA_AFD_OP_EVENT_SELECT: {
                PendingEvSig sigs[1]{};
                size_t sigCount = 0u;
                {
                    ScopedLock g(m_lock);
                    uint32_t slot = 0u;
                    auto* s = lookupSocketLocked(callerPid, req.socketHandle, slot);
                    if (!s) { req.outWsaError = MICA_WSAENOTSOCK; return 0xC0000008u; }
                    s->boundEventHandle = (req.arg1 != 0u) ? req.bufVa : 0ULL;
                    s->eventMask        = req.arg1;
                    if (req.bufVa != 0ULL && req.arg1 != 0u) {
                        s->nonBlocking = true;
                        ++m_wsaEventSelectBinds;
                        // Authentic level-triggered-on-arm check: signal immediately if conditions already hold!
                        uint32_t readyBits = 0u;
                        if (s->state == SOCK_STATE_LISTENING) {
                            for (size_t i = 0; i < MAX_AFD_SOCKETS; ++i) {
                                if (m_sockets[i].inUse && m_sockets[i].listenSlot == static_cast<int32_t>(slot) && !m_sockets[i].accepted) {
                                    readyBits |= MICA_FD_ACCEPT;
                                    break;
                                }
                            }
                        } else if (s->state == SOCK_STATE_CONNECTED) {
                            if (s->rxCount > 0u) readyBits |= MICA_FD_READ;
                            if (!s->shutWr && !s->peerClosed) readyBits |= MICA_FD_WRITE;
                            if (s->peerClosed) readyBits |= MICA_FD_CLOSE;
                        } else if (s->sockType == MICA_SOCK_DGRAM && s->udpCount > 0u) {
                            readyBits |= MICA_FD_READ;
                        }
                        if ((readyBits & s->eventMask) != 0u) {
                            latchEventLocked(*s, readyBits, sigs, sigCount, 1u);
                        }
                    }
                }
                flushSignalsUnlocked(sigs, sigCount);
                return 0u;
            }

            case MICA_AFD_OP_ENUM_EVENTS: {
                PendingEvSig sigs[1]{};
                size_t sigCount = 0u;
                {
                    ScopedLock g(m_lock);
                    uint32_t slot = 0u;
                    auto* s = lookupSocketLocked(callerPid, req.socketHandle, slot);
                    if (!s) { req.outWsaError = MICA_WSAENOTSOCK; return 0xC0000008u; }
                    req.outOptVal    = s->pendingEvents & (s->eventMask ? s->eventMask : 0xFFFFFFFFu);
                    s->pendingEvents = 0u;
                    if (req.bufVa != 0ULL) {
                        sigs[sigCount++] = PendingEvSig{callerPid, req.bufVa, true};
                    }
                }
                flushSignalsUnlocked(sigs, sigCount);
                return 0u;
            }

            default:
                req.outWsaError = MICA_WSAEINVAL;
                return 0xC000000Du;
        }
    }

    // ========================================================================
    // SSN 0xE2: Multi-Socket WSAPoll / select Readiness Multiplexor
    // ========================================================================
    int32_t pollSockets(uint32_t callerPid, MicaWsaPollFd* fds, uint32_t count) noexcept {
        ScopedLock g(m_lock);
        ++m_totalPollCalls;
        int32_t ready = 0;
        for (uint32_t i = 0; i < count; ++i) {
            fds[i].revents = 0;
            uint32_t slot = 0u;
            auto* s = lookupSocketLocked(callerPid, fds[i].fd, slot);
            if (!s) {
                fds[i].revents = MICA_POLLNVAL;
                ++ready;
                continue;
            }
            int16_t rev = computePollReventsLocked(slot, fds[i].events);
            fds[i].revents = rev;
            if (rev != 0) ++ready;
        }
        return ready;
    }

    // ========================================================================
    // SSN 0xE3: Live NDIS Adapter, IPv4 Route, ARP Cache, Socket & Telemetry Queries
    // ========================================================================
    MicaNetStackTelemetry getTelemetry(uint32_t wdkExportsTotal) noexcept {
        micant::km::e1000_baremetal::NetAdapterInfo eInfo{};
        micant::km::e1000_baremetal::BareMetalE1000Engine::get().queryAdapterInfo(eInfo);

        ScopedLock g(m_lock);
        MicaNetStackTelemetry t{};
        t.magic               = MICA_NET_57_MAGIC;
        t.wdkExportsTotal     = wdkExportsTotal;
        t.activeAdapters      = eInfo.present ? 2u : 1u;
        for (size_t i = 0; i < MAX_NDIS_PROTOCOLS; ++i) if (m_protocols[i].inUse) ++t.activeProtocols;
        for (size_t i = 0; i < MAX_NDIS_BINDINGS; ++i)  if (m_bindings[i].inUse)  ++t.activeBindings;
        for (size_t i = 0; i < MAX_AFD_SOCKETS; ++i)    if (m_sockets[i].inUse)   ++t.activeSockets;
        t.activeRoutes        = eInfo.present ? 3u : 1u;
        t.activeArpEntries    = (eInfo.present && micant::km::e1000_baremetal::BareMetalE1000Engine::get().isGatewayMacValid()) ? 2u : 1u;
        t.firewallArmed       = m_fwArmed ? 1u : 0u;
        t.firewallBlockedPort = m_fwBlockedPort;
        t.totalSocketsCreated       = m_totalSocketsCreated;
        t.totalSocketsClosed        = m_totalSocketsClosed;
        t.totalAutoReclaimedSockets = m_totalAutoReclaimed;
        t.totalLoopbackTcpBytes     = m_totalLoopbackTcpBytes;
        t.totalLoopbackUdpPkts      = m_totalLoopbackUdpPkts;
        t.totalPollCalls            = m_totalPollCalls;
        t.totalNdisSends            = m_totalNdisSends;
        t.totalNdisOids             = m_totalNdisOids;
        t.totalFirewallBlocked      = m_totalFirewallBlocked;
        t.totalWdkNdisCalls         = m_totalWdkNdisCalls;
        return t;
    }

    uint32_t queryAdapters(MicaNdisAdapterInfo* outBuf, uint32_t maxCount) noexcept {
        if (!outBuf || maxCount == 0u) return 0u;
        micant::km::e1000_baremetal::NetAdapterInfo eInfo{};
        micant::km::e1000_baremetal::BareMetalE1000Engine::get().queryAdapterInfo(eInfo);

        ScopedLock g(m_lock);
        uint32_t cnt = 0u;
        uint16_t loBindings = 0u, nicBindings = 0u;
        for (size_t i = 0; i < MAX_NDIS_BINDINGS; ++i) {
            if (!m_bindings[i].inUse) continue;
            if (m_bindings[i].ifIndex == 1u) ++loBindings;
            else if (m_bindings[i].ifIndex == 2u) ++nicBindings;
        }

        // Adapter 1: Software Loopback Interface
        if (cnt < maxCount) {
            auto& a = outBuf[cnt++];
            a = MicaNdisAdapterInfo{};
            a.ifIndex        = 1u;
            a.mediaType      = 1u;
            a.mtu            = 65536u;
            a.linkUp         = 1u;
            a.linkSpeedMbps  = 10000u;
            a.ipv4Net        = loopbackIpNet();
            a.netmaskNet     = 0x000000FFu; // 255.0.0.0
            a.boundProtocols = loBindings;
            a.txPackets      = m_totalLoopbackTxPkts;
            a.rxPackets      = m_totalLoopbackRxPkts;
            copyAscii(a.name, sizeof(a.name), "Software Loopback 1");
        }
        // Adapter 2: Intel e1000e Hardware PCIe NIC
        if (cnt < maxCount && eInfo.present) {
            auto& a = outBuf[cnt++];
            a = MicaNdisAdapterInfo{};
            a.ifIndex        = 2u;
            a.mediaType      = 6u; // Ethernet
            a.mtu            = 1500u;
            a.linkUp         = eInfo.linkUp;
            a.linkSpeedMbps  = 1000u;
            a.ipv4Net        = eInfo.ipv4Addr;
            a.netmaskNet     = eInfo.subnetMask;
            a.gatewayNet     = eInfo.gatewayIp;
            a.dnsNet         = eInfo.dnsIp;
            a.msiVector      = eInfo.msiVector;
            std::memcpy(a.mac, eInfo.mac, 6);
            a.vendorId       = eInfo.vendorId;
            a.deviceId       = eInfo.deviceId;
            a.boundProtocols = nicBindings;
            a.txPackets      = eInfo.txPackets;
            a.rxPackets      = eInfo.rxPackets;
            copyAscii(a.name, sizeof(a.name), "Intel 82574L e1000e");
        }
        return cnt;
    }

    uint32_t queryRoutes(MicaIpRouteEntry* outBuf, uint32_t maxCount) noexcept {
        if (!outBuf || maxCount == 0u) return 0u;
        micant::km::e1000_baremetal::NetAdapterInfo eInfo{};
        micant::km::e1000_baremetal::BareMetalE1000Engine::get().queryAdapterInfo(eInfo);

        ScopedLock g(m_lock);
        uint32_t cnt = 0u;
        if (cnt < maxCount) {
            outBuf[cnt++] = MicaIpRouteEntry{
                0x0000007Fu, 0x000000FFu, loopbackIpNet(), 1u, 1u, 0x5u /* Up|Loopback */, m_totalLoopbackTxPkts
            };
        }
        if (eInfo.present && cnt < maxCount) {
            outBuf[cnt++] = MicaIpRouteEntry{
                eInfo.ipv4Addr & eInfo.subnetMask, eInfo.subnetMask, 0u, 2u, 10u, 0x1u /* Up */, eInfo.txPackets
            };
        }
        if (eInfo.present && eInfo.gatewayIp != 0u && cnt < maxCount) {
            outBuf[cnt++] = MicaIpRouteEntry{
                0u, 0u, eInfo.gatewayIp, 2u, 20u, 0x3u /* Up|Gateway */, eInfo.txPackets
            };
        }
        return cnt;
    }

    uint32_t queryArpCache(MicaArpEntry* outBuf, uint32_t maxCount) noexcept {
        if (!outBuf || maxCount == 0u) return 0u;
        auto& e1k = micant::km::e1000_baremetal::BareMetalE1000Engine::get();
        micant::km::e1000_baremetal::NetAdapterInfo eInfo{};
        e1k.queryAdapterInfo(eInfo);

        uint32_t cnt = 0u;
        if (cnt < maxCount) {
            auto& e = outBuf[cnt++];
            e = MicaArpEntry{};
            e.ipv4Net    = loopbackIpNet();
            e.ifIndex    = 1u;
            e.valid      = 1u;
            e.isStatic   = 1u;
            e.updatedTsc = readTsc();
        }
        if (eInfo.present && e1k.isGatewayMacValid() && cnt < maxCount) {
            auto& e = outBuf[cnt++];
            e = MicaArpEntry{};
            e.ipv4Net    = eInfo.gatewayIp;
            e.ifIndex    = 2u;
            std::memcpy(e.mac, eInfo.gatewayMac, 6);
            e.valid      = 1u;
            e.isStatic   = 0u;
            e.updatedTsc = readTsc();
        }
        return cnt;
    }

    uint32_t queryActiveSockets(MicaAfdSocketEntry* outBuf, uint32_t maxCount) noexcept {
        if (!outBuf || maxCount == 0u) return 0u;
        ScopedLock g(m_lock);
        uint32_t cnt = 0u;
        for (size_t i = 0; i < MAX_AFD_SOCKETS && cnt < maxCount; ++i) {
            const auto& s = m_sockets[i];
            if (!s.inUse) continue;
            auto& e = outBuf[cnt++];
            e = MicaAfdSocketEntry{};
            e.ownerPid       = s.ownerPid;
            e.sockType       = s.sockType;
            e.state          = s.state;
            e.localIpNet     = s.localIpNet;
            e.remoteIpNet    = s.remoteIpNet;
            e.localPortHost  = s.localPortHost;
            e.remotePortHost = s.remotePortHost;
            e.rxQueuedBytes  = (s.sockType == MICA_SOCK_STREAM) ? s.rxCount
                             : ((s.udpCount > 0u) ? s_afdUdpQueue[i][s.udpHead].length : 0u);
            e.flags = (s.nonBlocking ? 1u : 0u) |
                      (s.reuseAddr   ? 2u : 0u) |
                      (s.tcpNoDelay  ? 4u : 0u) |
                      (s.isLoopback  ? 8u : 0u);
        }
        return cnt;
    }

    // ========================================================================
    // Milestone 57: 6 Authentic Ring-0 WDK NDIS 6 Exports (106 -> 112 WDK!)
    // ========================================================================

    int32_t wdkRegisterProtocolDriver(const MicaNdisProtocolChars* chars, void** outProtocolHandle) noexcept {
        if (!chars || !outProtocolHandle) return static_cast<int32_t>(0xC000000Du);
        *outProtocolHandle = nullptr;
        ScopedLock g(m_lock);
        ++m_totalWdkNdisCalls;
        for (size_t i = 0; i < MAX_NDIS_PROTOCOLS; ++i) {
            if (!m_protocols[i].inUse) {
                uint32_t nextGen = (m_protocols[i].generation + 1u) & 0xFFFFu;
                if (nextGen == 0u) nextGen = 1u;
                m_protocols[i] = NdisProtocolSlot{};
                m_protocols[i].inUse           = true;
                m_protocols[i].generation      = nextGen;
                m_protocols[i].majorVer        = chars->majorNdisVersion ? chars->majorNdisVersion : 6u;
                m_protocols[i].minorVer        = chars->minorNdisVersion;
                m_protocols[i].protocolContext = chars->protocolContext;
                m_protocols[i].receiveHandler  = chars->receiveHandler;
                copyAscii(m_protocols[i].name, sizeof(m_protocols[i].name), chars->protocolName);
                *outProtocolHandle = makeProtoHandle(static_cast<uint32_t>(i), nextGen);
                return 0;
            }
        }
        return static_cast<int32_t>(0xC000009Au);
    }

    void wdkDeregisterProtocolDriver(void* protocolHandle) noexcept {
        uint32_t slot = 0u, gen = 0u;
        if (!decodeProtoHandle(protocolHandle, slot, gen)) return;
        ScopedLock g(m_lock);
        ++m_totalWdkNdisCalls;
        if (!m_protocols[slot].inUse || m_protocols[slot].generation != gen) return;
        // Release any active adapter bindings owned by this protocol
        for (size_t i = 0; i < MAX_NDIS_BINDINGS; ++i) {
            if (m_bindings[i].inUse && m_bindings[i].protocolSlot == slot) {
                m_bindings[i].inUse = false;
            }
        }
        if (m_fwArmed && m_fwOwnerProtocolSlot == slot) {
            m_fwArmed             = false;
            m_fwBlockedPort       = 0u;
            m_fwOwnerProtocolSlot = 0xFFFFFFFFu;
        }
        m_protocols[slot].inUse = false;
    }

    int32_t wdkOpenAdapterEx(
        void* protocolHandle,
        uint32_t ifIndex,
        void* protocolBindingContext,
        void** outBindingHandle
    ) noexcept {
        if (!outBindingHandle || (ifIndex != 1u && ifIndex != 2u)) return static_cast<int32_t>(0xC000000Du);
        *outBindingHandle = nullptr;
        uint32_t pSlot = 0u, pGen = 0u;
        if (!decodeProtoHandle(protocolHandle, pSlot, pGen)) return static_cast<int32_t>(0xC0000008u);
        ScopedLock g(m_lock);
        ++m_totalWdkNdisCalls;
        if (!m_protocols[pSlot].inUse || m_protocols[pSlot].generation != pGen) return static_cast<int32_t>(0xC0000008u);
        for (size_t i = 0; i < MAX_NDIS_BINDINGS; ++i) {
            if (!m_bindings[i].inUse) {
                uint32_t nextGen = (m_bindings[i].generation + 1u) & 0xFFFFu;
                if (nextGen == 0u) nextGen = 1u;
                m_bindings[i].inUse          = true;
                m_bindings[i].generation     = nextGen;
                m_bindings[i].protocolSlot   = pSlot;
                m_bindings[i].ifIndex        = ifIndex;
                m_bindings[i].bindingContext = protocolBindingContext;
                *outBindingHandle = makeBindHandle(static_cast<uint32_t>(i), nextGen);
                return 0;
            }
        }
        return static_cast<int32_t>(0xC000009Au);
    }

    int32_t wdkCloseAdapterEx(void* bindingHandle) noexcept {
        uint32_t bSlot = 0u, bGen = 0u;
        if (!decodeBindHandle(bindingHandle, bSlot, bGen)) return static_cast<int32_t>(0xC0000008u);
        ScopedLock g(m_lock);
        ++m_totalWdkNdisCalls;
        if (!m_bindings[bSlot].inUse || m_bindings[bSlot].generation != bGen) return static_cast<int32_t>(0xC0000008u);
        m_bindings[bSlot].inUse = false;
        return 0;
    }

    int32_t wdkSendNetBufferLists(void* bindingHandle, const MicaNdisNetBuffer* nbl) noexcept {
        if (!nbl || !nbl->dataPtr || nbl->dataLength == 0u) return static_cast<int32_t>(0xC000000Du);
        uint32_t bSlot = 0u, bGen = 0u;
        if (!decodeBindHandle(bindingHandle, bSlot, bGen)) return static_cast<int32_t>(0xC0000008u);

        MicaNdisReceiveNblFn rxFn = nullptr;
        void* rxCtx = nullptr;
        uint32_t ifIdx = 0u;
        {
            ScopedLock g(m_lock);
            ++m_totalWdkNdisCalls;
            ++m_totalNdisSends;
            if (!m_bindings[bSlot].inUse || m_bindings[bSlot].generation != bGen) return static_cast<int32_t>(0xC0000008u);
            if (nbl->dstPortHost != 0u && checkFirewallBlockedLocked(nbl->dstPortHost)) {
                return static_cast<int32_t>(0xC0000022u);
            }
            ifIdx = m_bindings[bSlot].ifIndex;
            uint32_t pSlot = m_bindings[bSlot].protocolSlot;
            if (pSlot < MAX_NDIS_PROTOCOLS && m_protocols[pSlot].inUse) {
                rxFn  = m_protocols[pSlot].receiveHandler;
                rxCtx = m_bindings[bSlot].bindingContext ? m_bindings[bSlot].bindingContext : m_protocols[pSlot].protocolContext;
            }
            if (ifIdx == 1u || (nbl->flags & 1u) != 0u) {
                ++m_totalLoopbackTxPkts;
                ++m_totalLoopbackRxPkts;
            }
        }
        // Indicate NBL into protocol driver's ReceiveNetBufferLists handler outside lock!
        if ((ifIdx == 1u || (nbl->flags & 1u) != 0u) && rxFn != nullptr) {
            rxFn(rxCtx, nbl->dataPtr, nbl->dataLength, ifIdx);
        }
        return 0;
    }

    int32_t wdkOidRequest(void* bindingHandle, MicaNdisOidRequest* req) noexcept {
        if (!req || !req->infoBuffer) return static_cast<int32_t>(0xC000000Du);
        uint32_t bSlot = 0u, bGen = 0u;
        if (!decodeBindHandle(bindingHandle, bSlot, bGen)) return static_cast<int32_t>(0xC0000008u);

        uint32_t ifIdx = 0u;
        uint32_t pSlot = 0u;
        {
            ScopedLock g(m_lock);
            ++m_totalWdkNdisCalls;
            ++m_totalNdisOids;
            if (!m_bindings[bSlot].inUse || m_bindings[bSlot].generation != bGen) return static_cast<int32_t>(0xC0000008u);
            ifIdx = m_bindings[bSlot].ifIndex;
            pSlot = m_bindings[bSlot].protocolSlot;

            if (req->oid == MICA_OID_GEN_CURRENT_PKT_FILTER) {
                if (req->requestType == 1u && req->infoBufferLength >= sizeof(uint32_t)) {
                    uint32_t cmd = *static_cast<const uint32_t*>(req->infoBuffer);
                    if ((cmd & 0xFFFF0000u) == 0xF1000000u && (cmd & 0xFFFFu) != 0u) {
                        m_fwArmed             = true;
                        m_fwBlockedPort       = static_cast<uint16_t>(cmd & 0xFFFFu);
                        m_fwOwnerProtocolSlot = pSlot;
                    } else if (cmd == 0u) {
                        m_fwArmed             = false;
                        m_fwBlockedPort       = 0u;
                        m_fwOwnerProtocolSlot = 0xFFFFFFFFu;
                    }
                    req->bytesWritten = sizeof(uint32_t);
                    return 0;
                }
                if (req->requestType == 0u && req->infoBufferLength >= 12u) {
                    auto* out = static_cast<uint32_t*>(req->infoBuffer);
                    out[0] = m_fwArmed ? 1u : 0u;
                    out[1] = m_fwBlockedPort;
                    out[2] = static_cast<uint32_t>(m_totalFirewallBlocked);
                    req->bytesWritten = 12u;
                    return 0;
                }
            }
        }

        micant::km::e1000_baremetal::NetAdapterInfo eInfo{};
        micant::km::e1000_baremetal::BareMetalE1000Engine::get().queryAdapterInfo(eInfo);

        switch (req->oid) {
            case MICA_OID_GEN_LINK_STATE:
                if (req->infoBufferLength < sizeof(uint32_t)) return static_cast<int32_t>(0xC0000023u);
                *static_cast<uint32_t*>(req->infoBuffer) = (ifIdx == 1u) ? 1u : eInfo.linkUp;
                req->bytesWritten = sizeof(uint32_t);
                return 0;
            case MICA_OID_GEN_MAXIMUM_FRAME_SIZE:
                if (req->infoBufferLength < sizeof(uint32_t)) return static_cast<int32_t>(0xC0000023u);
                *static_cast<uint32_t*>(req->infoBuffer) = (ifIdx == 1u) ? 65536u : 1500u;
                req->bytesWritten = sizeof(uint32_t);
                return 0;
            case MICA_OID_802_3_CURRENT_ADDRESS:
                if (req->infoBufferLength < 6u) return static_cast<int32_t>(0xC0000023u);
                if (ifIdx == 1u) {
                    static constexpr uint8_t loMac[6] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x01};
                    std::memcpy(req->infoBuffer, loMac, 6);
                } else {
                    std::memcpy(req->infoBuffer, eInfo.mac, 6);
                }
                req->bytesWritten = 6u;
                return 0;
            case MICA_OID_GEN_STATISTICS:
                if (req->infoBufferLength < 16u) return static_cast<int32_t>(0xC0000023u);
                {
                    auto* out = static_cast<uint64_t*>(req->infoBuffer);
                    out[0] = (ifIdx == 1u) ? m_totalLoopbackTxPkts : eInfo.txPackets;
                    out[1] = (ifIdx == 1u) ? m_totalLoopbackRxPkts : eInfo.rxPackets;
                    req->bytesWritten = 16u;
                }
                return 0;
            default:
                return static_cast<int32_t>(0xC00000BBu); // STATUS_NOT_SUPPORTED
        }
    }
};

} // namespace micant::km::net_stack
