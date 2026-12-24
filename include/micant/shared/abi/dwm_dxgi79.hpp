#pragma once
/**
 * @file dwm_dxgi79.hpp
 * @brief Clean-Room Windows NT x64 Sovereign dwmapi.dll (37th Known DLL) &
 *        dxgi.dll (38th Known DLL) Ring-0 WDDM/DWM Composition & SwapChain ABI +
 *        Landmark 264-Export WDK ABI (Milestone 79).
 *
 * 100% self-contained (<cstdint> & <cstddef> only) for zero-drift sharing across
 * ntoskrnl.exe, micadiag.sys, ntdll.dll, kernel32.dll, dwmapi.dll, dxgi.dll,
 * and standalone MicaNT-Drivers (-ffreestanding -Wall -Wextra -Wpedantic -Werror).
 */

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_DWM_DXGI79_MAGIC               = 0x44443739u; // 'DD79'
inline constexpr uint32_t MICA_IOCTL_DIAG_DWMDXGI79_WDK_AUDIT = 0x00220104u;

// Disjoint per-PID Ring-0 Handle Tags (0x6C & 0x6E — unused by all prior tags)
inline constexpr uint64_t MICA_DWM_THUMB_HANDLE_TAG           = 0x6C000000ULL;
inline constexpr uint64_t MICA_DXGI_SWAPCHAIN_HANDLE_TAG      = 0x6E000000ULL;

// Ring-0 NtDwmDxgiOpMica (SSN 0x10E) operation codes
inline constexpr uint32_t MICA_DD_OP_DWM_QUERY_ENABLED  = 1u;
inline constexpr uint32_t MICA_DD_OP_DWM_SET_ATTR       = 2u;
inline constexpr uint32_t MICA_DD_OP_DWM_GET_ATTR       = 3u;
inline constexpr uint32_t MICA_DD_OP_DWM_EXTEND_FRAME   = 4u;
inline constexpr uint32_t MICA_DD_OP_DWM_TIMING_FLUSH   = 5u; // param1=1 => flush VSync tick
inline constexpr uint32_t MICA_DD_OP_DWM_BLUR_BEHIND    = 6u;
inline constexpr uint32_t MICA_DD_OP_DWM_THUMB_REGISTER = 7u;
inline constexpr uint32_t MICA_DD_OP_DWM_THUMB_UPDATE   = 8u;
inline constexpr uint32_t MICA_DD_OP_DWM_THUMB_QUERY_SZ = 9u;
inline constexpr uint32_t MICA_DD_OP_DWM_THUMB_UNREG    = 10u;
inline constexpr uint32_t MICA_DD_OP_DXGI_QUERY_ADAPTER = 11u;
inline constexpr uint32_t MICA_DD_OP_DXGI_QUERY_OUTPUT  = 12u;
inline constexpr uint32_t MICA_DD_OP_DXGI_WAIT_VBLANK   = 13u;
inline constexpr uint32_t MICA_DD_OP_DXGI_SC_CREATE     = 14u;
inline constexpr uint32_t MICA_DD_OP_DXGI_SC_PRESENT    = 15u;
inline constexpr uint32_t MICA_DD_OP_DXGI_SC_RESIZE     = 16u;
inline constexpr uint32_t MICA_DD_OP_DXGI_SC_STATS      = 17u;
inline constexpr uint32_t MICA_DD_OP_DXGI_SC_DESTROY    = 18u;

#pragma pack(push, 1)

struct MicaDwmTimingReply {
    uint64_t cRefresh;
    uint64_t qpcVBlank;
    uint64_t qpcRefreshPeriod;
    uint32_t rateRefreshNum;
    uint32_t rateRefreshDen;
    uint32_t colorizationArgb;
    uint32_t opaqueBlend;
};
static_assert(sizeof(MicaDwmTimingReply) == 40, "MicaDwmTimingReply must be 40 bytes");

struct MicaDxgiAdapterInfo {
    char     description[64];
    uint32_t vendorId;
    uint32_t deviceId;
    uint32_t subSysId;
    uint32_t revision;
    uint64_t dedicatedVideoMemory;
    uint64_t dedicatedSystemMemory;
    uint64_t sharedSystemMemory;
    uint32_t luidLow;
    int32_t  luidHigh;
    uint32_t flags;
    uint32_t reserved[3];
};
static_assert(sizeof(MicaDxgiAdapterInfo) == 128, "MicaDxgiAdapterInfo must be 128 bytes");

struct MicaDxgiOutputInfo {
    char     deviceName[32];
    int32_t  left;
    int32_t  top;
    int32_t  right;
    int32_t  bottom;
    uint32_t attachedToDesktop;
    uint32_t rotation;
    uint32_t refreshHz;
    uint32_t bpp;
    uint64_t vblankCount;
    uint64_t lastVBlankQpc;
    uint32_t reserved[4];
};
static_assert(sizeof(MicaDxgiOutputInfo) == 96, "MicaDxgiOutputInfo must be 96 bytes");

struct MicaDxgiSwapChainInfo {
    uint64_t scHandle;
    uint64_t hwnd;
    uint32_t width;
    uint32_t height;
    uint32_t format;
    uint32_t bufferCount;
    uint32_t windowed;
    uint32_t swapEffect;
    uint32_t flags;
    uint32_t presentCount;
    uint64_t lastPresentQpc;
    uint32_t syncRefreshCount;
    uint32_t reserved[3];
};
static_assert(sizeof(MicaDxgiSwapChainInfo) == 72, "MicaDxgiSwapChainInfo must be 72 bytes");

struct MicaDwmDxgiOpReq {
    uint32_t op;
    uint32_t status;
    uint64_t handle;
    uint64_t hwnd;
    uint64_t hwnd2;
    uint64_t outBufVa;
    uint32_t outBufBytes;
    uint32_t param1;
    uint32_t param2;
    uint32_t param3;
    uint32_t param4;
    int32_t  mLeft;
    int32_t  mRight;
    int32_t  mTop;
    int32_t  mBottom;
    uint32_t val32;
    uint32_t outCount;
    uint32_t reserved[43];
};
static_assert(sizeof(MicaDwmDxgiOpReq) == 256, "MicaDwmDxgiOpReq must be 256 bytes");

struct MicaDwmDxgi79Telemetry {
    uint32_t magic;                  // MICA_DWM_DXGI79_MAGIC ('DD79')
    uint32_t dwmAttrSetsTotal;
    uint32_t dwmFlushesTotal;
    uint32_t dwmThumbsOpened;
    uint32_t dwmThumbsActive;
    uint32_t dwmThumbsAutoReclaimed;
    uint32_t dxgiSwapChainsOpened;
    uint32_t dxgiSwapChainsActive;
    uint32_t dxgiSwapChainsAutoReclaimed;
    uint32_t dxgiPresentsTotal;
    uint32_t dxgiVBlanksTotal;
    uint32_t apDwmDxgiCalls;
    uint32_t wdkDwmDxgiCalls;
    uint32_t wdkExportCount;         // 264
    uint32_t knownDllCount;          // 38
    uint32_t apiSetContractCount;    // 52
    uint32_t gopWidth;               // 1920
    uint32_t gopHeight;              // 1080
    uint32_t reserved[6];
};
static_assert(sizeof(MicaDwmDxgi79Telemetry) == 96, "MicaDwmDxgi79Telemetry must be 96 bytes");

struct MicaDwmDxgi79WdkAuditReply {
    uint32_t magic;                  // MICA_DWM_DXGI79_MAGIC ('DD79')
    uint32_t wdkTotalExports;        // 264
    uint32_t setAllAndAreSetOk;
    uint32_t clearAllAndAreClearOk;
    uint32_t findClearIdx;
    uint32_t findSetIdx;
    uint32_t findSetAndClearIdx;
    uint32_t numClearBefore;
    uint32_t numClearAfter;
    uint32_t rangeNegCheckOk;
    uint32_t reserved[6];
};
static_assert(sizeof(MicaDwmDxgi79WdkAuditReply) == 64, "MicaDwmDxgi79WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
