#pragma once
/**
 * @file net_ext.hpp
 * @brief Clean-Room Windows NT x64 Multi-Core Network Ecosystem ABI:
 *        IPv6 (AF_INET6 ::1) Loopback, Kernel WSAEventSelect, AP-Core AFD
 *        Multiplexing, Winsock Kernel (WSK) + NDIS 6 NBL Pool WDK Exports
 *        (174 -> 180 Exports), & M68 Telemetry (Milestone 68).
 *
 * Shared cleanly across Ring-0 ntoskrnl.exe, micadiag.sys, ntdll.dll,
 * ws2_32.dll, iphlpapi.dll, winhttp.dll, and MicaNT-Drivers (0-byte drift,
 * -ffreestanding -Wall -Wextra -Wpedantic -Werror).
 */

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_NET68_MAGIC                = 0x4E453638u; // 'NE68'
inline constexpr uint32_t MICA_IOCTL_DIAG_NET68_WDK_AUDIT = 0x002200D8u;

// Authentic Windows AF_INET6 & IPv6 socket options
inline constexpr uint32_t MICA_AF_INET6                   = 23u;
inline constexpr uint32_t MICA_IPPROTO_IPV6               = 41u;
inline constexpr uint32_t MICA_IPV6_V6ONLY                = 27u;

// Authentic Windows WSAEventSelect FD_* network event flags
inline constexpr uint32_t MICA_FD_READ                    = 0x00000001u;
inline constexpr uint32_t MICA_FD_WRITE                   = 0x00000002u;
inline constexpr uint32_t MICA_FD_OOB                     = 0x00000004u;
inline constexpr uint32_t MICA_FD_ACCEPT                  = 0x00000008u;
inline constexpr uint32_t MICA_FD_CONNECT                 = 0x00000010u;
inline constexpr uint32_t MICA_FD_CLOSE                   = 0x00000020u;

// Extended SSN 0xE1 AFD Operations (backwards-compatible with 72-byte MicaAfdOpReq!)
inline constexpr uint32_t MICA_AFD_OP_EVENT_SELECT        = 17u;
inline constexpr uint32_t MICA_AFD_OP_ENUM_EVENTS         = 18u;

// Authentic Win64 sockaddr_in6 (28 bytes)
struct MicaSockAddrIn6 {
    uint16_t sin6_family;
    uint16_t sin6_port;
    uint32_t sin6_flowinfo;
    uint8_t  sin6_addr[16];
    uint32_t sin6_scope_id;
};

// Authentic WDK Winsock Kernel (WSK) Client NPI & Registration Structures (Milestone 68)
inline constexpr uint32_t MICA_WSK_REG_MAGIC      = 0x57534B52u; // 'WSKR'
inline constexpr uint32_t MICA_WSK_PROVIDER_MAGIC = 0x57534B50u; // 'WSKP'
inline constexpr uint32_t MICA_NDIS_NBL_MAGIC     = 0x4E424C36u; // 'NBL6'

struct MicaWskClientNpi {
    void*    clientContext;
    uint32_t version;           // 0x0100 (WSK 1.0)
    uint32_t flags;
    uint64_t dispatchPtr;
};

struct MicaWskRegistration {
    uint32_t magic;             // MICA_WSK_REG_MAGIC ('WSKR')
    uint32_t slotId;
    uint32_t active;
    uint32_t providerCaptured;
    void*    clientContext;
    uint64_t reserved[3];
};

struct MicaWskProviderNpi {
    uint32_t magic;             // MICA_WSK_PROVIDER_MAGIC ('WSKP')
    uint32_t version;           // 0x0100
    void*    clientHandle;
    uint64_t dispatchFlags;     // Supported WSK ops bitmask (TCP/UDP/IPv4/IPv6)
    uint64_t reserved[2];
};

struct MicaWdkNetBufferList {
    uint32_t magic;             // MICA_NDIS_NBL_MAGIC ('NBL6')
    uint32_t dataCapacity;
    uint32_t dataLength;
    uint32_t flags;
    void*    poolHandle;
    uint8_t* dataPtr;
    uint64_t nextNbl;
    uint64_t reserved[3];
};

// SSN 0xFC: NtQueryNet68Telemetry Snapshot (96 B)
struct MicaNet68Telemetry {
    uint32_t magic;                // MICA_NET68_MAGIC ('NE68')
    uint32_t ipv6SocketsCreated;   // Total AF_INET6 sockets created
    uint32_t ipv6SocketsActive;    // Currently open AF_INET6 sockets (0 at idle!)
    uint32_t ipv6LoopbackBytes;    // Total AF_INET6 ::1 TCP/UDP bytes transferred
    uint32_t apNetSyscalls;        // Total AFD/Net syscalls executed directly on physical AP Cores 1..3!
    uint32_t wsaEventSelectBinds;  // Total kernel WSAEventSelect bindings
    uint32_t wsaEventsSignaled;    // Total Ring-0 Ob Events signaled by AFD on FD_ACCEPT/FD_READ/FD_CLOSE
    uint32_t wskRegistrations;     // Total Ring-0 WskRegister calls
    uint32_t wskClientsActive;     // Active Ring-0 WSK registrations (0 at idle!)
    uint32_t nblAllocations;       // Total Ring-0 NdisAllocateNetBufferAndNetBufferList calls
    uint32_t nblActive;            // Active allocated NBLs (0 at idle!)
    uint32_t wdkExportCount;       // 180
    uint32_t reserved[12];
};

// IOCTL 0x002200D8: Milestone 68 180-Export WDK Audit Reply (micadiag.sys, 176 IAT imports) (64 B)
struct MicaNet68WdkAuditReply {
    uint32_t magic;                // MICA_NET68_MAGIC ('NE68')
    uint32_t exportsTested;        // 6 (WskRegister/Deregister/Capture/Release, NdisAllocNbl/FreeNbl)
    uint32_t wskRegisterOk;        // 1
    uint32_t wskCaptureOk;         // 1
    uint32_t wskProviderVersion;   // 0x0100
    uint32_t wskDeregisterOk;      // 1
    uint32_t nblAllocAndDataOk;    // 1
    uint32_t nblBytesVerified;     // Exact verified NBL buffer bytes
    uint32_t nblFreeOk;            // 1
    uint32_t wdkTotalExports;      // 180
    uint32_t reserved[6];
};

static_assert(sizeof(MicaSockAddrIn6) == 28, "MicaSockAddrIn6 ABI mismatch");
static_assert(sizeof(MicaWskClientNpi) == 24, "MicaWskClientNpi ABI mismatch");
static_assert(sizeof(MicaWskRegistration) == 48, "MicaWskRegistration ABI mismatch");
static_assert(sizeof(MicaWskProviderNpi) == 40, "MicaWskProviderNpi ABI mismatch");
static_assert(sizeof(MicaWdkNetBufferList) == 64, "MicaWdkNetBufferList ABI mismatch");
static_assert(sizeof(MicaNet68Telemetry) == 96, "MicaNet68Telemetry ABI mismatch");
static_assert(sizeof(MicaNet68WdkAuditReply) == 64, "MicaNet68WdkAuditReply ABI mismatch");

} // namespace micant::abi
