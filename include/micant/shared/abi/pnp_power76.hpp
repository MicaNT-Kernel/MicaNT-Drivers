#pragma once
/**
 * @file pnp_power76.hpp
 * @brief Clean-Room Windows NT x64 Sovereign setupapi.dll (PnP Device & Interface
 *        Enumeration) & powrprof.dll (ACPI Power Schemes, Capabilities & Processor
 *        Power Info) Ring-0 ABI + Landmark 240-Export WDK PnP/Power ABI (Milestone 76).
 *
 * 100% self-contained (<cstdint> & <cstddef> only) for zero-drift sharing across
 * ntoskrnl.exe, micadiag.sys, ntdll.dll, kernel32.dll, setupapi.dll, powrprof.dll,
 * and standalone MicaNT-Drivers (-ffreestanding -Wall -Wextra -Wpedantic -Werror).
 */

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_PNP_PWR76_MAGIC                = 0x50503736u; // 'PP76'
inline constexpr uint32_t MICA_IOCTL_DIAG_PNPPWR76_WDK_AUDIT  = 0x002200F8u;
// Disjoint per-PID HDEVINFO handle tag (0x66 — unused by all prior Ring-0 handle tags)
inline constexpr uint64_t MICA_DEVINFO_HANDLE_TAG             = 0x66000000ULL;

// Canonical SetupAPI DIGCF flags
inline constexpr uint32_t MICA_DIGCF_DEFAULT         = 0x00000001u;
inline constexpr uint32_t MICA_DIGCF_PRESENT         = 0x00000002u;
inline constexpr uint32_t MICA_DIGCF_ALLCLASSES      = 0x00000004u;
inline constexpr uint32_t MICA_DIGCF_PROFILE         = 0x00000008u;
inline constexpr uint32_t MICA_DIGCF_DEVICEINTERFACE = 0x00000010u;

// Canonical WDK DEVICE_REGISTRY_PROPERTY values for IoGetDeviceProperty
inline constexpr uint32_t MICA_DEVPROP_DEVICE_DESCRIPTION = 0u;
inline constexpr uint32_t MICA_DEVPROP_HARDWARE_ID        = 1u;
inline constexpr uint32_t MICA_DEVPROP_CLASS_NAME         = 7u;
inline constexpr uint32_t MICA_DEVPROP_MANUFACTURER       = 11u;
inline constexpr uint32_t MICA_DEVPROP_PDO_NAME           = 14u;

// Ring-0 NtPnpPowerOpMica (SSN 0x108) operation codes
inline constexpr uint32_t MICA_PP_OP_OPEN_DEVINFO_SET   = 1u;
inline constexpr uint32_t MICA_PP_OP_CLOSE_DEVINFO_SET  = 2u;
inline constexpr uint32_t MICA_PP_OP_ENUM_DEVICES       = 3u;
inline constexpr uint32_t MICA_PP_OP_ENUM_INTERFACES    = 4u;
inline constexpr uint32_t MICA_PP_OP_REGISTER_INTERFACE = 5u;
inline constexpr uint32_t MICA_PP_OP_QUERY_POWER_CAPS   = 6u;
inline constexpr uint32_t MICA_PP_OP_ENUM_SCHEMES       = 7u;
inline constexpr uint32_t MICA_PP_OP_GET_ACTIVE_SCHEME  = 8u;
inline constexpr uint32_t MICA_PP_OP_SET_ACTIVE_SCHEME  = 9u;
inline constexpr uint32_t MICA_PP_OP_READ_SCHEME_VALUE  = 10u;
inline constexpr uint32_t MICA_PP_OP_WRITE_SCHEME_VALUE = 11u;

// Canonical Power Setting Index keys (param1 on READ/WRITE_SCHEME_VALUE)
inline constexpr uint32_t MICA_PWR_VAL_AC_MIN_THROTTLE  = 1u;
inline constexpr uint32_t MICA_PWR_VAL_AC_MAX_THROTTLE  = 2u;
inline constexpr uint32_t MICA_PWR_VAL_DC_MIN_THROTTLE  = 3u;
inline constexpr uint32_t MICA_PWR_VAL_DC_MAX_THROTTLE  = 4u;
inline constexpr uint32_t MICA_PWR_VAL_AC_DISPLAY_IDLE  = 5u;
inline constexpr uint32_t MICA_PWR_VAL_DC_DISPLAY_IDLE  = 6u;

#pragma pack(push, 1)

struct MicaGuid16 {
    uint32_t data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t  data4[8];
};
static_assert(sizeof(MicaGuid16) == 16, "MicaGuid16 must be 16 bytes");

struct MicaPnpDeviceRecord {
    uint32_t   devNodeId;
    uint32_t   parentId;
    uint8_t    bus;
    uint8_t    dev;
    uint8_t    func;
    uint8_t    classCode;
    uint8_t    subClass;
    uint8_t    progIf;
    uint8_t    pnpState;
    uint8_t    powerStateD;
    uint16_t   vendorId;
    uint16_t   deviceId;
    uint8_t    isPci;
    uint8_t    pmCapSupported;
    uint16_t   reserved0;
    MicaGuid16 classGuid;
    char       instanceId[48];
    char       hardwareId[48];
    char       serviceName[32];
    char       deviceDesc[48];
    char       manufacturer[24];
    char       className[16];
};
static_assert(sizeof(MicaPnpDeviceRecord) == 256, "MicaPnpDeviceRecord must be 256 bytes");

struct MicaDeviceInterfaceRecord {
    uint32_t   flags;       // SPINT_ACTIVE (0x1) | SPINT_DEFAULT (0x2)
    uint32_t   devNodeId;
    uint32_t   enabled;
    uint32_t   reserved0;
    MicaGuid16 interfaceGuid;
    char       symbolicLink[128];
};
static_assert(sizeof(MicaDeviceInterfaceRecord) == 160, "MicaDeviceInterfaceRecord must be 160 bytes");

struct MicaPowerSchemeRecord {
    MicaGuid16 schemeGuid;
    uint32_t   isActive;
    uint32_t   acMinThrottle;
    uint32_t   acMaxThrottle;
    uint32_t   dcMinThrottle;
    uint32_t   dcMaxThrottle;
    uint32_t   acDisplayTimeoutSec;
    uint32_t   dcDisplayTimeoutSec;
    uint32_t   reserved0;
    char       friendlyName[48];
    char       description[32];
};
static_assert(sizeof(MicaPowerSchemeRecord) == 128, "MicaPowerSchemeRecord must be 128 bytes");

struct MicaPowerCapsRecord {
    uint8_t    powerButtonPresent;
    uint8_t    sleepButtonPresent;
    uint8_t    lidPresent;
    uint8_t    systemS1;
    uint8_t    systemS2;
    uint8_t    systemS3;
    uint8_t    systemS4;
    uint8_t    systemS5;
    uint8_t    batteriesPresent;
    uint8_t    acOnLine;
    uint8_t    charging;
    uint8_t    discharging;
    uint8_t    thermalControl;
    uint8_t    processorThrottle;
    uint8_t    pad0[2];
    uint32_t   platformRole;          // PlatformRoleWorkstation (3)
    uint32_t   cpuCount;
    uint32_t   nominalMhz;
    uint32_t   currentMhz;
    uint32_t   limitMhz;
    uint32_t   maxCapacity;
    uint32_t   remainingCapacity;
    uint32_t   batteryRate;
    uint32_t   estimatedTime;
    uint32_t   systemState;           // PowerSystemWorking (1 = S0)
    uint32_t   supportedSStatesMask;
    uint32_t   execSystemRefs;
    uint32_t   execDisplayRefs;
    uint32_t   reserved0;
    MicaGuid16 activeSchemeGuid;
    uint32_t   reserved1[2];
};
static_assert(sizeof(MicaPowerCapsRecord) == 96, "MicaPowerCapsRecord must be 96 bytes");

struct MicaPnpPwrOpReq {
    uint32_t   op;
    uint32_t   status;                // Win32 ERROR_* result
    uint64_t   handle;                // HDEVINFO handle (0x66000000 | slot)
    uint64_t   outBufVa;
    uint32_t   outBufBytes;
    uint32_t   outCount;
    uint32_t   totalCount;
    uint32_t   flags;                 // DIGCF_* or AC/DC flag
    uint32_t   param1;
    uint32_t   param2;
    uint32_t   param3;
    uint32_t   param4;
    MicaGuid16 guid1;                 // ClassGuid / InterfaceGuid / SchemeGuid
    MicaGuid16 guid2;                 // SubgroupGuid
    MicaGuid16 guid3;                 // SettingGuid
    char       text[152];
};
static_assert(sizeof(MicaPnpPwrOpReq) == 256, "MicaPnpPwrOpReq must be 256 bytes");

struct MicaPnpPwr76Telemetry {
    uint32_t magic;                   // MICA_PNP_PWR76_MAGIC ('PP76')
    uint32_t devInfoHandlesOpened;
    uint32_t devInfoHandlesActive;
    uint32_t devInfoHandlesAutoReclaimed;
    uint32_t livePnpDeviceCount;
    uint32_t liveInterfaceCount;
    uint32_t powerSchemeCount;
    uint32_t powerSchemeSwitches;
    uint32_t powerCallbacksRegistered;
    uint32_t powerCallbacksFired;
    uint32_t pnpQueriesTotal;
    uint32_t powerQueriesTotal;
    uint32_t apPnpPwrCalls;
    uint32_t wdkPnpPwrCalls;
    uint32_t wdkExportCount;          // 240
    uint32_t knownDllCount;           // 32
    uint32_t activeSchemeIndex;       // 0=Balanced, 1=HighPerf, 2=PowerSaver
    uint32_t reserved[7];
};
static_assert(sizeof(MicaPnpPwr76Telemetry) == 96, "MicaPnpPwr76Telemetry must be 96 bytes");

struct MicaPnpPwr76WdkAuditReply {
    uint32_t magic;                   // MICA_PNP_PWR76_MAGIC ('PP76')
    uint32_t wdkTotalExports;         // 240
    uint32_t ifaceRegistered;
    uint32_t ifaceEnabled;
    uint32_t ifaceEnumCount;
    uint32_t devPropDescLen;
    uint32_t devPropHwIdLen;
    uint32_t poCbRegistered;
    uint32_t poCbFiredCount;
    uint32_t poCbLastSchemeIdx;
    uint32_t poCbUnregistered;
    uint32_t poSetSysStateOk;
    uint32_t rtlEqualCiOk;
    uint32_t rtlEqualCsDiffOk;
    uint32_t reserved[2];
};
static_assert(sizeof(MicaPnpPwr76WdkAuditReply) == 64, "MicaPnpPwr76WdkAuditReply must be 64 bytes");

#pragma pack(pop)

// Canonical Windows Power Setting Callback Signature (PoRegisterPowerSettingCallback)
using MicaPowerSettingCallbackFn = int32_t (*)(
    const MicaGuid16* settingGuid,
    void*             value,
    uint32_t          valueLength,
    void*             context
);

} // namespace micant::abi
