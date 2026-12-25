#pragma once
// ============================================================================
// MicaNT: Canonical Freestanding Windows NT OpenGL/WGL (opengl32.dll 75th),
//         Direct3D 9 (d3d9.dll 76th), DirectInput 8 (dinput8.dll 77th),
//         PE32+ ImageHlp CheckSum (imagehlp.dll 78th),
//         & Landmark 360-Export WDK LUID / ZeroMem / BitMapRange ABI (Milestone 91)
// (include/micant/shared/abi/gl_d3d9_di_img91.hpp)
//
// Self-contained ISO C++23: ONLY <cstdint> and <cstddef>. Zero host STL.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M91_MAGIC                  = 0x4D393130u; // 'M910'
inline constexpr uint32_t MICA_IOCTL_DIAG_M91_WDK_AUDIT   = 0x00220134u;

// Disjoint Ring-0 Per-PID Handle Tags (4-point exit/crash auto-reclaimed + BSP/AP NtClose!)
inline constexpr uint64_t MICA_WGL_HANDLE_TAG             = 0xAA000000ULL; // HGLRC
inline constexpr uint64_t MICA_D3D9_HANDLE_TAG            = 0xAC000000ULL; // D3D9 Device
inline constexpr uint64_t MICA_DINPUT_HANDLE_TAG          = 0xAE000000ULL; // DirectInput8 Device

// Syscall 0x126 (NtGlD3d9DiImgOpMica) Operations
inline constexpr uint32_t MICA_M91_OP_WGL_CREATE_CTX      = 1u;
inline constexpr uint32_t MICA_M91_OP_WGL_DELETE_CTX      = 2u;
inline constexpr uint32_t MICA_M91_OP_WGL_NOTE_DRAW       = 3u;

inline constexpr uint32_t MICA_M91_OP_D3D9_CREATE_DEV     = 16u;
inline constexpr uint32_t MICA_M91_OP_D3D9_RELEASE_DEV    = 17u;
inline constexpr uint32_t MICA_M91_OP_D3D9_NOTE_FRAME     = 18u;

inline constexpr uint32_t MICA_M91_OP_DI_CREATE_DEV       = 32u;
inline constexpr uint32_t MICA_M91_OP_DI_RELEASE_DEV      = 33u;
inline constexpr uint32_t MICA_M91_OP_DI_SET_ACQUIRE      = 34u;
inline constexpr uint32_t MICA_M91_OP_DI_NOTE_POLL        = 35u;

inline constexpr uint32_t MICA_M91_OP_IMG_NOTE_CHECKSUM   = 48u;

struct MicaRtlBitMapRun {
    uint32_t startingIndex;
    uint32_t numberOfBits;
};
static_assert(sizeof(MicaRtlBitMapRun) == 8, "MicaRtlBitMapRun must be 8 bytes");

struct MicaDdkLuid {
    uint32_t lowPart;
    int32_t  highPart;
};
static_assert(sizeof(MicaDdkLuid) == 8, "MicaDdkLuid must be 8 bytes");

#pragma pack(push, 1)

struct MicaGlD3d9DiImgOpReq {
    uint32_t op;            // MICA_M91_OP_*
    uint32_t flags;         // Device kind (1=KBD, 2=MOUSE) / acquired flag
    uint64_t handle;        // Primary handle (HGLRC / D3D9 / DInput8)
    uint64_t handle2;       // HDC / HWND / extra
    uint32_t param1;        // Width / vertices / primitives / checksum
    uint32_t param2;        // Height / clears / presents
    uint32_t param3;        // Extra counter
    uint32_t status;        // 0 = OK
    char     textA[104];    // Device/image description
    char     textB[112];    // Extra metadata
};
static_assert(sizeof(MicaGlD3d9DiImgOpReq) == 256, "MicaGlD3d9DiImgOpReq must be 256 bytes");

struct MicaM91Telemetry {
    uint32_t magic;                  // MICA_M91_MAGIC ('M910')
    uint32_t wglContextsOpened;
    uint32_t wglContextsActive;
    uint32_t wglContextsReclaimed;
    uint32_t glDrawsTotal;
    uint32_t glVerticesTotal;
    uint32_t d3d9DevicesOpened;
    uint32_t d3d9DevicesActive;
    uint32_t d3d9DevicesReclaimed;
    uint32_t d3d9PresentsTotal;
    uint32_t d3d9PrimitivesTotal;
    uint32_t diDevicesOpened;
    uint32_t diDevicesActive;
    uint32_t diDevicesReclaimed;
    uint32_t diPollsTotal;
    uint32_t imgChecksumsTotal;
    uint32_t imgLastChecksum;
    uint32_t apOpsTotal;
    uint32_t wdkLuidRangeCalls;
    uint32_t wdkExportCount;         // 360
    uint32_t knownDllCount;          // 78
    uint32_t apiSetCount;            // 93
    uint32_t reserved[2];
};
static_assert(sizeof(MicaM91Telemetry) == 96, "MicaM91Telemetry must be 96 bytes");

struct MicaM91WdkAuditReply {
    uint32_t magic;                  // MICA_M91_MAGIC ('M910')
    uint32_t wdkExportCount;         // 360
    uint32_t luidOpsOk;              // RtlConvertLongToLuid + RtlConvertUlongToLuid + RtlCopyLuid
    uint32_t zeroMemOpsOk;           // RtlIsZeroMemory + RtlSecureZeroMemory
    uint32_t clearRunsOk;            // RtlFindClearRuns (total runs & longest-first ordering)
    uint32_t rangeBitsOk;            // RtlNumberOfSetBitsInRange + RtlNumberOfClearBitsInRange
    uint32_t clearRunCount;
    uint32_t run0Start;
    uint32_t run0Len;
    uint32_t rangeSetCount;
    uint32_t rangeClearCount;
    uint32_t wdkCallsTotal;
    uint32_t reserved[4];
};
static_assert(sizeof(MicaM91WdkAuditReply) == 64, "MicaM91WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
