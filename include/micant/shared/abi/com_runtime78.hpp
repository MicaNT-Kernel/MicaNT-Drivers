#pragma once
/**
 * @file com_runtime78.hpp
 * @brief Clean-Room Windows NT x64 Sovereign msvcrt.dll (35th Known DLL) &
 *        combase.dll (36th Known DLL: COM + WinRT Ro-APIs & HSTRING) Ring-0 ABI +
 *        Landmark 256-Export (2^8) WDK ABI (Milestone 78).
 *
 * 100% self-contained (<cstdint> & <cstddef> only) for zero-drift sharing across
 * ntoskrnl.exe, micadiag.sys, ntdll.dll, kernel32.dll, combase.dll, ole32.dll,
 * msvcrt.dll, and standalone MicaNT-Drivers (-ffreestanding -Wall -Wextra -Wpedantic -Werror).
 */

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_COM_RT78_MAGIC               = 0x43523738u; // 'CR78'
inline constexpr uint32_t MICA_IOCTL_DIAG_COMRT78_WDK_AUDIT = 0x00220100u;
// Disjoint per-PID COM/WinRT Class Registration handle tag (0x6A — unused by all prior tags)
inline constexpr uint64_t MICA_COM_REG_HANDLE_TAG           = 0x6A000000ULL;

// Ring-0 NtComRuntimeOpMica (SSN 0x10C) operation codes
inline constexpr uint32_t MICA_COM_OP_REGISTER_CLASS = 1u;
inline constexpr uint32_t MICA_COM_OP_REVOKE_CLASS   = 2u;
inline constexpr uint32_t MICA_COM_OP_QUERY_CLASS    = 3u;
inline constexpr uint32_t MICA_COM_OP_LIST_CLASSES   = 4u;
inline constexpr uint32_t MICA_COM_OP_GEN_GUID       = 5u;
inline constexpr uint32_t MICA_COM_OP_MTA_INC        = 6u;
inline constexpr uint32_t MICA_COM_OP_MTA_DEC        = 7u;
inline constexpr uint32_t MICA_COM_OP_NOTE_WINRT     = 8u;

// Canonical Win64 RTL_BITMAP structure (natural alignment, matches wdm.h RTL_BITMAP)
struct MicaRtlBitMap {
    uint32_t  sizeOfBitMap;
    uint32_t  pad0;
    uint32_t* buffer;
};
static_assert(sizeof(MicaRtlBitMap) == 16, "MicaRtlBitMap must be 16 bytes");

#pragma pack(push, 1)

struct MicaComGuid16 {
    uint32_t data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t  data4[8];
};
static_assert(sizeof(MicaComGuid16) == 16, "MicaComGuid16 must be 16 bytes");

struct MicaComClassEntry {
    uint64_t      regHandle;
    uint32_t      ownerPid;
    uint32_t      clsContext;
    uint32_t      flags;
    uint32_t      cookie;
    MicaComGuid16 clsid;
    char          activatableClassId[64];
    uint32_t      reserved[6];
};
static_assert(sizeof(MicaComClassEntry) == 128, "MicaComClassEntry must be 128 bytes");

struct MicaComRtOpReq {
    uint32_t      op;
    uint32_t      status;
    uint64_t      handle;
    uint64_t      outBufVa;
    uint32_t      outBufBytes;
    uint32_t      outCount;
    uint32_t      totalCount;
    uint32_t      flags;
    uint32_t      param1;
    uint32_t      param2;
    MicaComGuid16 guid;
    char          classId[96];
    char          extra[96];
};
static_assert(sizeof(MicaComRtOpReq) == 256, "MicaComRtOpReq must be 256 bytes");

struct MicaComRt78Telemetry {
    uint32_t magic;                  // MICA_COM_RT78_MAGIC ('CR78')
    uint32_t comRegsOpened;
    uint32_t comRegsActive;
    uint32_t comRegsAutoReclaimed;
    uint32_t comLookupsTotal;
    uint32_t winrtActivationsTotal;
    uint32_t hstringsTrackedTotal;
    uint32_t mtaUsageRefCount;
    uint32_t guidsGenerated;
    uint32_t apComRtCalls;
    uint32_t wdkComRtCalls;
    uint32_t wdkExportCount;         // 256 (2^8 Landmark!)
    uint32_t knownDllCount;          // 36
    uint32_t apiSetContractCount;    // 50
    uint32_t reserved[10];
};
static_assert(sizeof(MicaComRt78Telemetry) == 96, "MicaComRt78Telemetry must be 96 bytes");

struct MicaComRt78WdkAuditReply {
    uint32_t magic;                  // MICA_COM_RT78_MAGIC ('CR78')
    uint32_t wdkTotalExports;        // 256
    uint32_t ipv6LoopbackFmtOk;
    uint32_t ipv6LinkLocalFmtOk;
    uint32_t ipv6WideFmtOk;
    uint32_t ipv6ParseOk;
    uint32_t ipv6BadRejectOk;
    uint32_t bitmapInitSetClearOk;
    uint32_t bitmapFindAndSetIdx;
    uint32_t bitmapPopcountObserved;
    uint32_t bitmapExhaustRejectOk;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaComRt78WdkAuditReply) == 64, "MicaComRt78WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
