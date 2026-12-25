#pragma once
// ============================================================================
// MicaNT: Canonical Freestanding Windows NT Compression (cabinet.dll 55th),
//         WNet Network Provider Router (mpr.dll 56th),
//         XInput Gamepad Controller (xinput1_4.dll 57th),
//         DirectSound Hardware Audio (dsound.dll 58th),
//         & Landmark 320-Export WDK Compression / Splay Tree / PRNG ABI
//         (Milestone 86)
// (include/micant/shared/abi/cab_mpr_xinput_dsound86.hpp)
//
// Self-contained ISO C++23: ONLY <cstdint> and <cstddef>. Zero host STL.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M86_MAGIC                  = 0x4D383630u; // 'M860'
inline constexpr uint32_t MICA_IOCTL_DIAG_M86_WDK_AUDIT   = 0x00220120u;

// Disjoint Ring-0 Per-PID Handle Tags (4-point exit/crash auto-reclaimed!)
inline constexpr uint64_t MICA_CAB_HANDLE_TAG             = 0x8C000000ULL;
inline constexpr uint64_t MICA_MPR_HANDLE_TAG             = 0x8E000000ULL;
inline constexpr uint64_t MICA_DSOUND_HANDLE_TAG          = 0x90000000ULL;

// Syscall 0x11C (NtCabMprXInputDsoundOpMica) Operations
inline constexpr uint32_t MICA_M86_OP_CAB_CREATE_COMP     = 1u;
inline constexpr uint32_t MICA_M86_OP_CAB_COMPRESS        = 2u;
inline constexpr uint32_t MICA_M86_OP_CAB_CLOSE_COMP      = 3u;
inline constexpr uint32_t MICA_M86_OP_CAB_CREATE_DECOMP   = 4u;
inline constexpr uint32_t MICA_M86_OP_CAB_DECOMPRESS      = 5u;
inline constexpr uint32_t MICA_M86_OP_CAB_CLOSE_DECOMP    = 6u;
inline constexpr uint32_t MICA_M86_OP_CAB_RESET           = 7u;
inline constexpr uint32_t MICA_M86_OP_CAB_QUERY_INFO      = 8u;

inline constexpr uint32_t MICA_M86_OP_MPR_ADD_CONN        = 16u;
inline constexpr uint32_t MICA_M86_OP_MPR_CANCEL_CONN     = 17u;
inline constexpr uint32_t MICA_M86_OP_MPR_GET_CONN        = 18u;
inline constexpr uint32_t MICA_M86_OP_MPR_OPEN_ENUM       = 19u;
inline constexpr uint32_t MICA_M86_OP_MPR_ENUM_NEXT       = 20u;
inline constexpr uint32_t MICA_M86_OP_MPR_CLOSE_ENUM      = 21u;

inline constexpr uint32_t MICA_M86_OP_XINPUT_GET_STATE    = 32u;
inline constexpr uint32_t MICA_M86_OP_XINPUT_SET_STATE    = 33u;
inline constexpr uint32_t MICA_M86_OP_XINPUT_GET_CAPS     = 34u;
inline constexpr uint32_t MICA_M86_OP_XINPUT_GET_BATT     = 35u;
inline constexpr uint32_t MICA_M86_OP_XINPUT_ENABLE       = 36u;

inline constexpr uint32_t MICA_M86_OP_DSOUND_CREATE_DEV   = 48u;
inline constexpr uint32_t MICA_M86_OP_DSOUND_CLOSE_DEV    = 49u;
inline constexpr uint32_t MICA_M86_OP_DSOUND_SET_COOP     = 50u;
inline constexpr uint32_t MICA_M86_OP_DSOUND_CREATE_BUF   = 51u;
inline constexpr uint32_t MICA_M86_OP_DSOUND_CLOSE_BUF    = 52u;
inline constexpr uint32_t MICA_M86_OP_DSOUND_PLAY         = 53u;
inline constexpr uint32_t MICA_M86_OP_DSOUND_STOP         = 54u;
inline constexpr uint32_t MICA_M86_OP_DSOUND_SET_VOL      = 55u;
inline constexpr uint32_t MICA_M86_OP_DSOUND_GET_VOL      = 56u;
inline constexpr uint32_t MICA_M86_OP_DSOUND_GET_POS      = 57u;
inline constexpr uint32_t MICA_M86_OP_DSOUND_COMMIT_PCM   = 58u;

// Canonical Win64 RTL_SPLAY_LINKS (natural 8-byte pointer alignment)
struct MicaRtlSplayLinks {
    MicaRtlSplayLinks* parent;
    MicaRtlSplayLinks* leftChild;
    MicaRtlSplayLinks* rightChild;
};
static_assert(sizeof(MicaRtlSplayLinks) == 24, "MicaRtlSplayLinks must be 24 bytes");

#pragma pack(push, 1)

struct MicaCabMprXInputDsoundOpReq {
    uint32_t op;            // MICA_M86_OP_*
    uint32_t flags;         // Compression / WNet / XInput / DirectSound flags
    uint64_t handle;        // Primary handle (CAB / MPR Enum / DSound Dev or Buf)
    uint64_t handle2;       // Secondary handle / packed sticks / HWND / newly created Buf handle
    uint32_t param1;        // algorithm / dwType / userIndex / bufferBytes / volume / playCursor
    uint32_t param2;        // dwScope / packetNumber / vibMotors / sampleRate / writeCursor
    uint32_t param3;        // dwUsage / buttons+triggers / channels+bits / statusFlags / infoValue
    uint32_t status;        // Win32 error (0 = ERROR_SUCCESS)
    uint64_t inBufVa;       // Optional user input payload VA (compression input)
    uint32_t inBufBytes;
    uint32_t outBufBytes;
    uint64_t outBufVa;      // Optional user output payload VA (compression/decompression output)
    uint32_t outLen;
    uint32_t reserved0;
    char     textA[88];     // Local drive name ("Z:")
    char     textB[88];     // Remote UNC path ("\\micant-srv\share")
    uint8_t  reserved[8];
};
static_assert(sizeof(MicaCabMprXInputDsoundOpReq) == 256, "MicaCabMprXInputDsoundOpReq must be 256 bytes");

struct MicaM86Telemetry {
    uint32_t magic;                  // MICA_M86_MAGIC ('M860')
    uint32_t cabHandlesOpened;
    uint32_t cabHandlesActive;
    uint32_t cabHandlesReclaimed;
    uint32_t cabCompressOps;
    uint32_t cabDecompressOps;
    uint32_t cabBytesSaved;
    uint32_t mprConnsAdded;
    uint32_t mprConnsActive;
    uint32_t mprEnumsActive;
    uint32_t mprHandlesReclaimed;
    uint32_t xinputPolls;
    uint32_t xinputVibUpdates;
    uint32_t dsoundDevsOpened;
    uint32_t dsoundBufsOpened;
    uint32_t dsoundHandlesActive;
    uint32_t dsoundHandlesReclaimed;
    uint32_t dsoundPlaysTotal;
    uint32_t dsoundPcmBytesCommitted;
    uint32_t apOpsTotal;
    uint32_t wdkCompSplayCalls;
    uint32_t wdkExportCount;         // 320
    uint32_t knownDllCount;          // 58
    uint32_t apiSetCount;            // 73
};
static_assert(sizeof(MicaM86Telemetry) == 96, "MicaM86Telemetry must be 96 bytes");

struct MicaM86WdkAuditReply {
    uint32_t magic;                  // MICA_M86_MAGIC ('M860')
    uint32_t wdkExportCount;         // 320
    uint32_t workspaceSizeOk;        // RtlGetCompressionWorkSpaceSize
    uint32_t compressRatioOk;        // RtlCompressBuffer shrank repetitive payload
    uint32_t decompressExactOk;      // RtlDecompressBuffer bit-exact restore
    uint32_t compressedBytes;
    uint32_t decompressedBytes;
    uint32_t splayRotateOk;          // RtlSplay promoted deep node to root preserving BST order
    uint32_t splayPredSuccOk;        // RtlSubtreePredecessor & RtlSubtreeSuccessor
    uint32_t splayDeleteOk;          // RtlDelete cleanly removed node & preserved BST order
    uint32_t randomExOk;             // RtlRandomEx deterministic non-zero distinct sequence
    uint32_t randomSample1;
    uint32_t randomSample2;
    uint32_t wdkCallsTotal;
    uint32_t reserved[2];
};
static_assert(sizeof(MicaM86WdkAuditReply) == 64, "MicaM86WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
