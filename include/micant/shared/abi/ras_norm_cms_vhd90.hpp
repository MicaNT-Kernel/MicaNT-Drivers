#pragma once
// ============================================================================
// MicaNT: Canonical Freestanding Windows NT Remote Access / VPN (rasapi32.dll 71st),
//         Unicode Normalization & RFC 3492 IDNA (normaliz.dll 72nd),
//         WCS / ICC Color Management (mscms.dll 73rd),
//         Native Virtual Hard Disk VHD/VHDX API (virtdisk.dll 74th),
//         & Landmark 352-Export WDK UTF-8 / Ex-Init / Radix / RunClear / ElapsedTime ABI
//         (Milestone 90)
// (include/micant/shared/abi/ras_norm_cms_vhd90.hpp)
//
// Self-contained ISO C++23: ONLY <cstdint> and <cstddef>. Zero host STL.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M90_MAGIC                  = 0x4D393030u; // 'M900'
inline constexpr uint32_t MICA_IOCTL_DIAG_M90_WDK_AUDIT   = 0x00220130u;

// Disjoint Ring-0 Per-PID Handle Tags (4-point exit/crash auto-reclaimed + BSP/AP NtClose!)
inline constexpr uint64_t MICA_RAS_HANDLE_TAG             = 0xA4000000ULL; // HRASCONN
inline constexpr uint64_t MICA_CMS_HANDLE_TAG             = 0xA6000000ULL; // Bit 20: 0=HPROFILE, 1=HTRANSFORM
inline constexpr uint64_t MICA_VHD_HANDLE_TAG             = 0xA8000000ULL; // Virtual Disk HANDLE

// Syscall 0x124 (NtRasNormCmsVhdOpMica) Operations
inline constexpr uint32_t MICA_M90_OP_RAS_ENUM_ENTRIES    = 1u;
inline constexpr uint32_t MICA_M90_OP_RAS_DIAL            = 2u;
inline constexpr uint32_t MICA_M90_OP_RAS_HANGUP          = 3u;
inline constexpr uint32_t MICA_M90_OP_RAS_GET_STATUS      = 4u;
inline constexpr uint32_t MICA_M90_OP_RAS_ENUM_CONNS      = 5u;

inline constexpr uint32_t MICA_M90_OP_NORM_NOTE_OP        = 16u;

inline constexpr uint32_t MICA_M90_OP_CMS_OPEN_PROFILE    = 32u;
inline constexpr uint32_t MICA_M90_OP_CMS_CLOSE_PROFILE   = 33u;
inline constexpr uint32_t MICA_M90_OP_CMS_GET_HEADER      = 34u;
inline constexpr uint32_t MICA_M90_OP_CMS_CREATE_XFORM    = 35u;
inline constexpr uint32_t MICA_M90_OP_CMS_DELETE_XFORM    = 36u;
inline constexpr uint32_t MICA_M90_OP_CMS_NOTE_TRANSLATE  = 37u;

inline constexpr uint32_t MICA_M90_OP_VHD_CREATE          = 48u;
inline constexpr uint32_t MICA_M90_OP_VHD_OPEN            = 49u;
inline constexpr uint32_t MICA_M90_OP_VHD_CLOSE           = 50u;
inline constexpr uint32_t MICA_M90_OP_VHD_ATTACH          = 51u;
inline constexpr uint32_t MICA_M90_OP_VHD_DETACH          = 52u;
inline constexpr uint32_t MICA_M90_OP_VHD_GET_INFO        = 53u;
inline constexpr uint32_t MICA_M90_OP_VHD_SET_INFO        = 54u;
inline constexpr uint32_t MICA_M90_OP_VHD_GET_PHYS_PATH   = 55u;
inline constexpr uint32_t MICA_M90_OP_VHD_COMPACT         = 56u;

#pragma pack(push, 1)

struct MicaRasNormCmsVhdOpReq {
    uint32_t op;            // MICA_M90_OP_*
    uint32_t flags;         // RAS/CMS/VHD flags (e.g., DeviceId 2=VHD / 3=VHDX)
    uint64_t handle;        // Primary handle (HRASCONN / HPROFILE / HTRANSFORM / VHD HANDLE)
    uint64_t handle2;       // Secondary handle (parent profile / returned size64)
    uint64_t val64;         // VirtualSize / PhysicalSize / extra 64-bit value
    uint32_t param1;        // BlockSize / form / count / state
    uint32_t param2;        // SectorSize / colorCount / diskNumber
    uint32_t status;        // Win32 / RAS error (0 = ERROR_SUCCESS)
    uint32_t outLen;        // Output bytes written
    uint64_t inBufVa;       // Optional user input VA
    uint32_t inBufBytes;
    uint32_t outBufBytes;
    uint64_t outBufVa;      // Optional user output VA
    char     textA[104];    // Entry name / profile path / VHD path / physical path
    char     textB[80];     // Device name / phone / extra text
};
static_assert(sizeof(MicaRasNormCmsVhdOpReq) == 256, "MicaRasNormCmsVhdOpReq must be 256 bytes");

struct MicaM90Telemetry {
    uint32_t magic;                  // MICA_M90_MAGIC ('M900')
    uint32_t rasConnsOpened;
    uint32_t rasConnsActive;
    uint32_t rasConnsReclaimed;
    uint32_t normOpsTotal;
    uint32_t idnConversionsTotal;
    uint32_t cmsProfilesOpened;
    uint32_t cmsProfilesActive;
    uint32_t cmsXformsOpened;
    uint32_t cmsXformsActive;
    uint32_t cmsHandlesReclaimed;
    uint32_t cmsColorsTranslated;
    uint32_t vhdHandlesOpened;
    uint32_t vhdHandlesActive;
    uint32_t vhdHandlesReclaimed;
    uint32_t vhdAttachedCount;
    uint32_t vhdCompactionsTotal;
    uint32_t apOpsTotal;
    uint32_t wdkUtf8RadixCalls;
    uint32_t wdkExportCount;         // 352
    uint32_t knownDllCount;          // 74
    uint32_t apiSetCount;            // 89
    uint32_t reserved[2];
};
static_assert(sizeof(MicaM90Telemetry) == 96, "MicaM90Telemetry must be 96 bytes");

struct MicaM90WdkAuditReply {
    uint32_t magic;                  // MICA_M90_MAGIC ('M900')
    uint32_t wdkExportCount;         // 352
    uint32_t utf8RoundtripOk;        // RtlUnicodeToUTF8N <-> RtlUTF8ToUnicodeN incl. surrogate pairs
    uint32_t initStrExOk;            // RtlInitUnicodeStringEx + RtlInitAnsiStringEx incl. overflow guard
    uint32_t charIntRadixOk;         // RtlCharToInteger + RtlIntegerToChar (base 10/16/2/8)
    uint32_t backwardRunClearOk;     // RtlFindLastBackwardRunClear
    uint32_t elapsedTimeOk;          // RtlTimeToElapsedTimeFields
    uint32_t backRunStart;
    uint32_t backRunLen;
    uint32_t elapsedDays;
    uint32_t elapsedHours;
    uint32_t elapsedMins;
    uint32_t elapsedSecs;
    uint32_t wdkCallsTotal;
    uint32_t reserved[2];
};
static_assert(sizeof(MicaM90WdkAuditReply) == 64, "MicaM90WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
