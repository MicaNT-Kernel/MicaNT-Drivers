#pragma once
// ============================================================================
// MicaNT: Canonical Freestanding Windows NT WinInet (wininet.dll 51st),
//         MMCSS Multimedia Class Scheduler (avrt.dll 52nd),
//         Input Method Manager (imm32.dll 53rd),
//         GDI Accelerated Image Blitting (msimg32.dll 54th),
//         & Landmark 312-Export WDK Security Descriptor / SID ABI (Milestone 85)
// (include/micant/shared/abi/wininet_avrt_imm_msimg85.hpp)
//
// Self-contained ISO C++23: ONLY <cstdint> and <cstddef>. Zero host STL.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M85_MAGIC                  = 0x4D383530u; // 'M850'
inline constexpr uint32_t MICA_IOCTL_DIAG_M85_WDK_AUDIT   = 0x0022011Cu;

// Disjoint Ring-0 Per-PID Handle Tags (4-point exit/crash auto-reclaimed!)
inline constexpr uint64_t MICA_WININET_HANDLE_TAG         = 0x86000000ULL;
inline constexpr uint64_t MICA_AVRT_HANDLE_TAG            = 0x88000000ULL;
inline constexpr uint64_t MICA_IMM_HANDLE_TAG             = 0x8A000000ULL;

// Syscall 0x11A (NtWinInetAvrtImmMsImgOpMica) Operations
inline constexpr uint32_t MICA_M85_OP_INET_OPEN           = 1u;
inline constexpr uint32_t MICA_M85_OP_INET_CONNECT        = 2u;
inline constexpr uint32_t MICA_M85_OP_INET_OPEN_REQ       = 3u;
inline constexpr uint32_t MICA_M85_OP_INET_SEND_REQ       = 4u;
inline constexpr uint32_t MICA_M85_OP_INET_QUERY_INFO     = 5u;
inline constexpr uint32_t MICA_M85_OP_INET_READ           = 6u;
inline constexpr uint32_t MICA_M85_OP_INET_CLOSE          = 7u;
inline constexpr uint32_t MICA_M85_OP_INET_SET_COOKIE     = 8u;
inline constexpr uint32_t MICA_M85_OP_INET_GET_COOKIE     = 9u;

inline constexpr uint32_t MICA_M85_OP_AVRT_SET_CHARS      = 16u;
inline constexpr uint32_t MICA_M85_OP_AVRT_REVERT         = 17u;
inline constexpr uint32_t MICA_M85_OP_AVRT_SET_PRIO       = 18u;
inline constexpr uint32_t MICA_M85_OP_AVRT_QUERY_RESP     = 19u;

inline constexpr uint32_t MICA_M85_OP_IMM_CREATE_CTX      = 32u;
inline constexpr uint32_t MICA_M85_OP_IMM_DESTROY_CTX     = 33u;
inline constexpr uint32_t MICA_M85_OP_IMM_ASSOC_CTX       = 34u;
inline constexpr uint32_t MICA_M85_OP_IMM_GET_CTX         = 35u;
inline constexpr uint32_t MICA_M85_OP_IMM_SET_OPEN        = 36u;
inline constexpr uint32_t MICA_M85_OP_IMM_GET_OPEN        = 37u;
inline constexpr uint32_t MICA_M85_OP_IMM_SET_CONV        = 38u;
inline constexpr uint32_t MICA_M85_OP_IMM_GET_CONV        = 39u;
inline constexpr uint32_t MICA_M85_OP_IMM_SET_COMP        = 40u;
inline constexpr uint32_t MICA_M85_OP_IMM_GET_COMP        = 41u;

inline constexpr uint32_t MICA_M85_OP_MSIMG_RECORD_BLT    = 48u;

#pragma pack(push, 1)

struct MicaWinInetAvrtImmMsImgOpReq {
    uint32_t op;            // MICA_M85_OP_*
    uint32_t flags;         // WinInet / AVRT / IMM / MSIMG flags
    uint64_t handle;        // Primary handle (HINTERNET / AVRT / HIMC / HWND)
    uint64_t handle2;       // Secondary handle (parent HINTERNET / associated HIMC)
    uint32_t param1;        // port / priority / openStatus / convMode / bltKind
    uint32_t param2;        // service / taskIndex / sentMode / pixelCount / infoLevel
    uint32_t param3;        // responseCode / responsiveness / outFlags
    uint32_t status;        // Win32 error (0 = ERROR_SUCCESS)
    uint64_t inBufVa;       // Optional user input payload VA (UTF-16 comp / cookie value / body)
    uint32_t inBufBytes;
    uint32_t outBufBytes;
    uint64_t outBufVa;      // Optional user output payload VA (HTTP body / header / cookie / comp)
    uint32_t outLen;
    uint32_t reserved0;
    char     textA[96];     // Agent / host / path / taskName / cookieUrl
    char     textB[64];     // Verb / cookieName / extra
    uint8_t  reserved[24];
};
static_assert(sizeof(MicaWinInetAvrtImmMsImgOpReq) == 256, "MicaWinInetAvrtImmMsImgOpReq must be 256 bytes");

struct MicaM85Telemetry {
    uint32_t magic;                // MICA_M85_MAGIC ('M850')
    uint32_t inetHandlesOpened;
    uint32_t inetHandlesActive;
    uint32_t inetHandlesReclaimed;
    uint32_t inetRequestsSent;
    uint32_t inetCookiesActive;
    uint32_t avrtTasksOpened;
    uint32_t avrtTasksActive;
    uint32_t avrtTasksReclaimed;
    uint32_t avrtPriorityChanges;
    uint32_t immCtxOpened;
    uint32_t immCtxActive;
    uint32_t immCtxReclaimed;
    uint32_t immCompUpdates;
    uint32_t msimgAlphaBlends;
    uint32_t msimgTransBlts;
    uint32_t msimgGradFills;
    uint32_t msimgPixelsTotal;
    uint32_t apOpsTotal;
    uint32_t wdkSecDescCalls;
    uint32_t wdkExportCount;       // 312
    uint32_t knownDllCount;        // 54
    uint32_t apiSetCount;          // 69
    uint32_t reserved0;
};
static_assert(sizeof(MicaM85Telemetry) == 96, "MicaM85Telemetry must be 96 bytes");

struct MicaM85WdkAuditReply {
    uint32_t magic;                // MICA_M85_MAGIC ('M850')
    uint32_t wdkExportCount;       // 312
    uint32_t denyAceOk;            // RtlAddAccessDeniedAce
    uint32_t aceCount;             // 2 (1 deny + 1 allow)
    uint32_t daclQueryOk;          // RtlGetDaclSecurityDescriptor
    uint32_t ownerGroupOk;         // RtlSetOwner/GetOwner + RtlSetGroup/GetGroup
    uint32_t copySidOk;            // RtlCopySid (valid + small-buf reject)
    uint32_t equalPrefixOk;        // RtlEqualPrefixSid (same domain=1, diff domain=0)
    uint32_t wdkCallsTotal;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM85WdkAuditReply) == 64, "MicaM85WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
