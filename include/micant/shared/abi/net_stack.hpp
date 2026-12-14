// ============================================================================
// MicaNT: Canonical NT Kernel Networking Stack ABI
//         (NDIS 6, AFD \Device\Afd Sockets, IPv4 Routing/ARP & Winsock2 — M57)
// (include/micant/shared/abi/net_stack.hpp)
//
// Description:
//   Zero-STL freestanding ABI shared across Ring-0 ntoskrnl.exe, tcpip.sys,
//   micadiag.sys, Ring-3 ntdll.dll, ws2_32.dll, and native Win32 apps:
//     - SSN 0xE1: NtAfdSocketOpMica (Unified AFD socket engine: Loopback 127.0.0.1
//       TCP/UDP + transparent Intel e1000e PCIe MSI 0x43 external network)
//     - SSN 0xE2: NtAfdPollMica (Multi-socket WSAPoll / select readiness multiplexor)
//     - SSN 0xE3: NtNetQueryStackTablesMica (NDIS Adapters, IPv4 Routes, ARP Cache,
//       Active Socket Table & MicaNetStackTelemetry)
//     - SSN 0xE4: NtNetLoopbackIcmpMica (ICMP Echo across Loopback & e1000e NIC)
//
// Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
// ============================================================================

#pragma once

#include <cstdint>

namespace micant::abi {

inline constexpr uint32_t MICA_NET_57_MAGIC        = 0x4E543537u; // 'NT57'
inline constexpr uint64_t MICA_AFD_HANDLE_TAG      = 0x62000000ULL;

// Canonical WinSock2 Address Family / Types / Protocols
inline constexpr uint32_t MICA_AF_INET             = 2u;
inline constexpr uint32_t MICA_SOCK_STREAM         = 1u;
inline constexpr uint32_t MICA_SOCK_DGRAM          = 2u;
inline constexpr uint32_t MICA_IPPROTO_ICMP        = 1u;
inline constexpr uint32_t MICA_IPPROTO_TCP         = 6u;
inline constexpr uint32_t MICA_IPPROTO_UDP         = 17u;

// Canonical WinSock2 Error Codes (WSA*)
inline constexpr uint32_t MICA_WSA_OK              = 0u;
inline constexpr uint32_t MICA_WSAEACCES           = 10013u;
inline constexpr uint32_t MICA_WSAEFAULT           = 10014u;
inline constexpr uint32_t MICA_WSAEINVAL           = 10022u;
inline constexpr uint32_t MICA_WSAEMFILE           = 10024u;
inline constexpr uint32_t MICA_WSAEWOULDBLOCK      = 10035u;
inline constexpr uint32_t MICA_WSAEALREADY         = 10037u;
inline constexpr uint32_t MICA_WSAENOTSOCK         = 10038u;
inline constexpr uint32_t MICA_WSAEMSGSIZE         = 10040u;
inline constexpr uint32_t MICA_WSAEOPNOTSUPP       = 10045u;
inline constexpr uint32_t MICA_WSAEADDRINUSE       = 10048u;
inline constexpr uint32_t MICA_WSAEADDRNOTAVAIL    = 10049u;
inline constexpr uint32_t MICA_WSAENETUNREACH      = 10051u;
inline constexpr uint32_t MICA_WSAECONNABORTED     = 10053u;
inline constexpr uint32_t MICA_WSAECONNRESET       = 10054u;
inline constexpr uint32_t MICA_WSAENOBUFS          = 10055u;
inline constexpr uint32_t MICA_WSAEISCONN          = 10056u;
inline constexpr uint32_t MICA_WSAENOTCONN         = 10057u;
inline constexpr uint32_t MICA_WSAESHUTDOWN        = 10058u;
inline constexpr uint32_t MICA_WSAETIMEDOUT        = 10060u;
inline constexpr uint32_t MICA_WSAECONNREFUSED     = 10061u;

// Canonical WinSock2 Socket Options & IOCTL Commands
inline constexpr uint32_t MICA_SOL_SOCKET          = 0x0000FFFFu;
inline constexpr uint32_t MICA_SO_REUSEADDR        = 0x00000004u;
inline constexpr uint32_t MICA_SO_SNDBUF           = 0x00001001u;
inline constexpr uint32_t MICA_SO_RCVBUF           = 0x00001002u;
inline constexpr uint32_t MICA_SO_RCVTIMEO         = 0x00001006u;
inline constexpr uint32_t MICA_SO_ERROR            = 0x00001007u;
inline constexpr uint32_t MICA_SO_TYPE             = 0x00001008u;
inline constexpr uint32_t MICA_TCP_NODELAY         = 0x00000001u;

inline constexpr uint32_t MICA_FIONREAD            = 0x4004667Fu;
inline constexpr uint32_t MICA_FIONBIO             = 0x8004667Eu;

inline constexpr uint32_t MICA_SD_RECEIVE          = 0u;
inline constexpr uint32_t MICA_SD_SEND             = 1u;
inline constexpr uint32_t MICA_SD_BOTH             = 2u;

// Canonical WinSock2 WSAPoll Flags
inline constexpr int16_t  MICA_POLLRDNORM          = 0x0100;
inline constexpr int16_t  MICA_POLLRDBAND          = 0x0200;
inline constexpr int16_t  MICA_POLLIN              = 0x0300;
inline constexpr int16_t  MICA_POLLWRNORM          = 0x0010;
inline constexpr int16_t  MICA_POLLOUT             = 0x0010;
inline constexpr int16_t  MICA_POLLERR             = 0x0001;
inline constexpr int16_t  MICA_POLLHUP             = 0x0002;
inline constexpr int16_t  MICA_POLLNVAL            = 0x0004;

// SSN 0xE1 AFD Socket Operations
inline constexpr uint32_t MICA_AFD_OP_SOCKET       = 1u;
inline constexpr uint32_t MICA_AFD_OP_BIND         = 2u;
inline constexpr uint32_t MICA_AFD_OP_LISTEN       = 3u;
inline constexpr uint32_t MICA_AFD_OP_ACCEPT       = 4u;
inline constexpr uint32_t MICA_AFD_OP_CONNECT      = 5u;
inline constexpr uint32_t MICA_AFD_OP_SEND         = 6u;
inline constexpr uint32_t MICA_AFD_OP_RECV         = 7u;
inline constexpr uint32_t MICA_AFD_OP_SENDTO       = 8u;
inline constexpr uint32_t MICA_AFD_OP_RECVFROM     = 9u;
inline constexpr uint32_t MICA_AFD_OP_SHUTDOWN     = 10u;
inline constexpr uint32_t MICA_AFD_OP_CLOSE        = 11u;
inline constexpr uint32_t MICA_AFD_OP_IOCTL        = 12u;
inline constexpr uint32_t MICA_AFD_OP_SETSOCKOPT   = 13u;
inline constexpr uint32_t MICA_AFD_OP_GETSOCKOPT   = 14u;
inline constexpr uint32_t MICA_AFD_OP_GETSOCKNAME  = 15u;
inline constexpr uint32_t MICA_AFD_OP_GETPEERNAME  = 16u;

// SSN 0xE3 Query Table Selectors
inline constexpr uint32_t MICA_NET_Q_TELEMETRY     = 0u;
inline constexpr uint32_t MICA_NET_Q_ADAPTERS      = 1u;
inline constexpr uint32_t MICA_NET_Q_ROUTES        = 2u;
inline constexpr uint32_t MICA_NET_Q_ARP           = 3u;
inline constexpr uint32_t MICA_NET_Q_SOCKETS       = 4u;

// Canonical NDIS 6 OID Codes
inline constexpr uint32_t MICA_OID_GEN_LINK_STATE          = 0x00010202u;
inline constexpr uint32_t MICA_OID_GEN_MAXIMUM_FRAME_SIZE  = 0x00010106u;
inline constexpr uint32_t MICA_OID_GEN_CURRENT_PKT_FILTER  = 0x0001010Eu;
inline constexpr uint32_t MICA_OID_GEN_STATISTICS          = 0x00020106u;
inline constexpr uint32_t MICA_OID_802_3_CURRENT_ADDRESS   = 0x01010102u;

// SSN 0xE1: Unified AFD Socket Request/Reply (80 B)
struct MicaAfdOpReq {
    uint32_t op{0u};
    uint32_t arg1{0u};          // sockType / backlog / how / level / ioctlCmd
    uint32_t arg2{0u};          // protocol / optName / flags
    uint32_t ipv4Net{0u};       // IPv4 address (network byte order)
    uint16_t portHost{0u};      // Port (host byte order)
    uint16_t outPortHost{0u};   // Peer/local port output (host byte order)
    uint32_t outIpv4Net{0u};    // Peer/local IPv4 output (network byte order)
    uint64_t socketHandle{0u};
    uint64_t outSocketHandle{0u};
    uint64_t bufVa{0u};
    uint32_t bufLen{0u};
    int32_t  outBytes{0};
    uint32_t optVal{0u};
    uint32_t outOptVal{0u};
    uint32_t outWsaError{0u};
    uint32_t reserved{0u};
};
static_assert(sizeof(MicaAfdOpReq) == 72, "MicaAfdOpReq ABI mismatch");

// Canonical WSAPOLLFD (16 B — exact Win64 WSAPOLLFD layout!)
struct MicaWsaPollFd {
    uint64_t fd{0u};
    int16_t  events{0};
    int16_t  revents{0};
    uint32_t pad{0u};
};
static_assert(sizeof(MicaWsaPollFd) == 16, "MicaWsaPollFd ABI mismatch");

// SSN 0xE2: Multi-Socket WSAPoll / select Request (32 B)
struct MicaAfdPollReq {
    uint64_t fdsVa{0u};
    uint32_t fdCount{0u};
    int32_t  timeoutMs{0};
    int32_t  outReadyCount{0};
    uint32_t outWsaError{0u};
    uint64_t reserved{0u};
};
static_assert(sizeof(MicaAfdPollReq) == 32, "MicaAfdPollReq ABI mismatch");

// NDIS 6 Miniport Adapter Descriptor (96 B)
struct MicaNdisAdapterInfo {
    uint32_t ifIndex{0u};
    uint32_t mediaType{0u};     // 1 = Loopback, 6 = Ethernet (MIB_IF_TYPE_ETHERNET_CSMACD)
    uint32_t mtu{1500u};
    uint32_t linkUp{0u};
    uint32_t linkSpeedMbps{0u};
    uint32_t ipv4Net{0u};
    uint32_t netmaskNet{0u};
    uint32_t gatewayNet{0u};
    uint32_t dnsNet{0u};
    uint32_t msiVector{0u};
    uint8_t  mac[6]{};
    uint16_t vendorId{0u};
    uint16_t deviceId{0u};
    uint16_t boundProtocols{0u};
    uint32_t reserved0{0u};
    uint64_t txPackets{0u};
    uint64_t rxPackets{0u};
    char     name[24]{};
};
static_assert(sizeof(MicaNdisAdapterInfo) == 96, "MicaNdisAdapterInfo ABI mismatch");

// IPv4 Routing Table Entry (32 B)
struct MicaIpRouteEntry {
    uint32_t destNet{0u};
    uint32_t maskNet{0u};
    uint32_t nextHopNet{0u};
    uint32_t ifIndex{0u};
    uint32_t metric{0u};
    uint32_t flags{0u};         // Bit 0 = Up, Bit 1 = Gateway, Bit 2 = Loopback
    uint64_t hits{0u};
};
static_assert(sizeof(MicaIpRouteEntry) == 32, "MicaIpRouteEntry ABI mismatch");

// ARP Neighbor Cache Entry (24 B)
struct MicaArpEntry {
    uint32_t ipv4Net{0u};
    uint32_t ifIndex{0u};
    uint8_t  mac[6]{};
    uint8_t  valid{0u};
    uint8_t  isStatic{0u};
    uint64_t updatedTsc{0u};
};
static_assert(sizeof(MicaArpEntry) == 24, "MicaArpEntry ABI mismatch");

// Active AFD Socket Snapshot Entry (32 B — netstat -ano!)
struct MicaAfdSocketEntry {
    uint32_t ownerPid{0u};
    uint32_t sockType{0u};
    uint32_t state{0u};
    uint32_t localIpNet{0u};
    uint32_t remoteIpNet{0u};
    uint16_t localPortHost{0u};
    uint16_t remotePortHost{0u};
    uint32_t rxQueuedBytes{0u};
    uint32_t flags{0u};         // Bit 0 = NonBlocking, Bit 1 = ReuseAddr, Bit 2 = NoDelay, Bit 3 = Loopback
};
static_assert(sizeof(MicaAfdSocketEntry) == 32, "MicaAfdSocketEntry ABI mismatch");

// SSN 0xE3 (selector=0): Milestone 57 Kernel Networking Stack Telemetry (128 B)
struct MicaNetStackTelemetry {
    uint32_t magic{0u};
    uint32_t wdkExportsTotal{0u};
    uint32_t activeAdapters{0u};
    uint32_t activeProtocols{0u};
    uint32_t activeBindings{0u};
    uint32_t activeSockets{0u};
    uint32_t activeRoutes{0u};
    uint32_t activeArpEntries{0u};
    uint32_t firewallArmed{0u};
    uint32_t firewallBlockedPort{0u};
    uint64_t totalSocketsCreated{0u};
    uint64_t totalSocketsClosed{0u};
    uint64_t totalAutoReclaimedSockets{0u};
    uint64_t totalLoopbackTcpBytes{0u};
    uint64_t totalLoopbackUdpPkts{0u};
    uint64_t totalPollCalls{0u};
    uint64_t totalNdisSends{0u};
    uint64_t totalNdisOids{0u};
    uint64_t totalFirewallBlocked{0u};
    uint64_t totalWdkNdisCalls{0u};
    uint64_t reserved{0u};
};
static_assert(sizeof(MicaNetStackTelemetry) == 128, "MicaNetStackTelemetry ABI mismatch");

// SSN 0xE4: Loopback or External ICMP Echo Reply (24 B)
struct MicaNetPingReply {
    uint32_t destIpNet{0u};
    uint32_t replyIpNet{0u};
    uint32_t rttUs{0u};
    uint32_t ttl{0u};
    uint32_t bytes{0u};
    uint32_t isLoopback{0u};
};
static_assert(sizeof(MicaNetPingReply) == 24, "MicaNetPingReply ABI mismatch");

} // namespace micant::abi
