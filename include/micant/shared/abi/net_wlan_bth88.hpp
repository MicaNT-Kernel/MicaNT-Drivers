#pragma once
// ============================================================================
// MicaNT: Canonical Freestanding Windows NT Winsock Extensions (mswsock.dll 63rd),
//         DHCP Client Service (dhcpcsvc.dll 64th),
//         Native Wi-Fi 802.11 API (wlanapi.dll 65th),
//         Bluetooth Radios & Devices API (bluetoothapis.dll 66th),
//         & Landmark 336-Export WDK AVL Enum / TimeFields / BitScan ABI
//         (Milestone 88)
// (include/micant/shared/abi/net_wlan_bth88.hpp)
//
// Self-contained ISO C++23: ONLY <cstdint> and <cstddef>. Zero host STL.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M88_MAGIC                  = 0x4D383830u; // 'M880'
inline constexpr uint32_t MICA_IOCTL_DIAG_M88_WDK_AUDIT   = 0x00220128u;

// Disjoint Ring-0 Per-PID Handle Tags (4-point exit/crash auto-reclaimed!)
inline constexpr uint64_t MICA_WLAN_HANDLE_TAG            = 0x98000000ULL;
inline constexpr uint64_t MICA_BTH_HANDLE_TAG             = 0x9A000000ULL; // Bit 23: 0=Radio, 0x80=FindRadio, 0xC0=FindDev
inline constexpr uint64_t MICA_DHCP_HANDLE_TAG            = 0x9C000000ULL;

// Syscall 0x120 (NtNetWlanBthOpMica) Operations
inline constexpr uint32_t MICA_M88_OP_MSWSOCK_ACCEPTEX      = 1u;
inline constexpr uint32_t MICA_M88_OP_MSWSOCK_TRANSMITFILE  = 2u;
inline constexpr uint32_t MICA_M88_OP_MSWSOCK_CONNECTEX     = 3u;
inline constexpr uint32_t MICA_M88_OP_MSWSOCK_DISCONNECTEX  = 4u;
inline constexpr uint32_t MICA_M88_OP_MSWSOCK_RECVMSG       = 5u;

inline constexpr uint32_t MICA_M88_OP_DHCP_INIT             = 16u;
inline constexpr uint32_t MICA_M88_OP_DHCP_CLEANUP          = 17u;
inline constexpr uint32_t MICA_M88_OP_DHCP_REQUEST_PARAM    = 18u;
inline constexpr uint32_t MICA_M88_OP_DHCP_REG_CHANGE       = 19u;
inline constexpr uint32_t MICA_M88_OP_DHCP_DEREG_CHANGE     = 20u;
inline constexpr uint32_t MICA_M88_OP_DHCP_UNDO_PARAMS      = 21u;

inline constexpr uint32_t MICA_M88_OP_WLAN_OPEN             = 32u;
inline constexpr uint32_t MICA_M88_OP_WLAN_CLOSE            = 33u;
inline constexpr uint32_t MICA_M88_OP_WLAN_ENUM_IF          = 34u;
inline constexpr uint32_t MICA_M88_OP_WLAN_GET_NETS         = 35u;
inline constexpr uint32_t MICA_M88_OP_WLAN_SCAN             = 36u;
inline constexpr uint32_t MICA_M88_OP_WLAN_QUERY_IF         = 37u;

inline constexpr uint32_t MICA_M88_OP_BTH_FIND_FIRST_RAD    = 48u;
inline constexpr uint32_t MICA_M88_OP_BTH_FIND_NEXT_RAD     = 49u;
inline constexpr uint32_t MICA_M88_OP_BTH_FIND_CLOSE_RAD    = 50u;
inline constexpr uint32_t MICA_M88_OP_BTH_GET_RAD_INFO      = 51u;
inline constexpr uint32_t MICA_M88_OP_BTH_FIND_FIRST_DEV    = 52u;
inline constexpr uint32_t MICA_M88_OP_BTH_FIND_NEXT_DEV     = 53u;
inline constexpr uint32_t MICA_M88_OP_BTH_FIND_CLOSE_DEV    = 54u;
inline constexpr uint32_t MICA_M88_OP_BTH_IS_DISCOVERABLE   = 55u;
inline constexpr uint32_t MICA_M88_OP_BTH_IS_CONNECTABLE    = 56u;
inline constexpr uint32_t MICA_M88_OP_BTH_ENABLE_DISCOVERY  = 57u;
inline constexpr uint32_t MICA_M88_OP_BTH_CLOSE_RADIO       = 58u;

#pragma pack(push, 1)

struct MicaNetWlanBthOpReq {
    uint32_t op;            // MICA_M88_OP_*
    uint32_t flags;         // Op flags / WLAN opcode / DHCP option flags
    uint64_t handle;        // Primary handle (WLAN client / BT find / BT radio / DHCP reg)
    uint64_t handle2;       // Secondary handle (BT radio returned by FindFirstRadio / socket)
    uint32_t param1;        // clientVer / optId / idx / bytesXfer / enableBool
    uint32_t param2;        // negVer / count / signal / classOfDevice / prevState
    uint32_t param3;        // ifState / channel / subver+mfg / connFlags
    uint32_t status;        // Win32 error (0 = ERROR_SUCCESS)
    uint64_t val64;         // BT 48-bit MAC address / bytes transferred
    uint64_t outBufVa;      // Optional user output payload VA
    uint32_t outBufBytes;
    uint32_t outLen;
    uint8_t  guid[16];      // WLAN interface GUID
    char     textA[96];     // Adapter / interface description / profile / BT name / domain
    char     textB[80];     // SSID / extra string
};
static_assert(sizeof(MicaNetWlanBthOpReq) == 256, "MicaNetWlanBthOpReq must be 256 bytes");

struct MicaM88Telemetry {
    uint32_t magic;                  // MICA_M88_MAGIC ('M880')
    uint32_t mswsockAcceptExTotal;
    uint32_t mswsockTransmitTotal;
    uint32_t mswsockConnectExTotal;
    uint32_t mswsockBytesXfer;
    uint32_t dhcpParamQueries;
    uint32_t dhcpRegsOpened;
    uint32_t dhcpRegsActive;
    uint32_t dhcpRegsReclaimed;
    uint32_t wlanClientsOpened;
    uint32_t wlanClientsActive;
    uint32_t wlanClientsReclaimed;
    uint32_t wlanScansTotal;
    uint32_t bthHandlesOpened;
    uint32_t bthHandlesActive;
    uint32_t bthHandlesReclaimed;
    uint32_t bthDiscoveryToggles;
    uint32_t apOpsTotal;
    uint32_t wdkAvlBitTimeCalls;
    uint32_t wdkExportCount;         // 336
    uint32_t knownDllCount;          // 66
    uint32_t apiSetCount;            // 81
    uint32_t reserved[2];
};
static_assert(sizeof(MicaM88Telemetry) == 96, "MicaM88Telemetry must be 96 bytes");

struct MicaM88WdkAuditReply {
    uint32_t magic;                  // MICA_M88_MAGIC ('M880')
    uint32_t wdkExportCount;         // 336
    uint32_t avlEnumRestartOk;       // RtlEnumerateGenericTableAvl ascending order
    uint32_t avlEnumNoSplayOk;       // RtlEnumerateGenericTableWithoutSplayingAvl ascending order
    uint32_t avlGetElementOk;        // RtlGetElementGenericTableAvl index 0, mid, last, OOB
    uint32_t avlEnumCount;           // Exact count enumerated (12)
    uint32_t timeFieldsToTimeOk;     // RtlTimeFieldsToTime roundtrip + leap year + bad date reject
    uint32_t rtlCheckBitOk;          // RtlCheckBit set/clear/OOB verified
    uint32_t bitScanMsbLsbOk;        // RtlFindMostSignificantBit + RtlFindLeastSignificantBit (0, 1, high64)
    uint32_t ulongByteSwapOk;        // RtlUlongByteSwap(0x12345678) == 0x78563412
    uint32_t wdkCallsTotal;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM88WdkAuditReply) == 64, "MicaM88WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
