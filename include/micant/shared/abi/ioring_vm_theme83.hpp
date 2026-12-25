#pragma once
// ============================================================================
// MicaNT: Canonical Freestanding Windows 11 IoRing, Extended VM Placeholders
//         (VirtualAlloc2 / MapViewOfFile3 / Offer / Reclaim / Discard),
//         ShCore DPI & UxTheme Visual-Style ABI (Milestone 83)
// (include/micant/shared/abi/ioring_vm_theme83.hpp)
//
// Shared across ntoskrnl.exe, native PE32+ .sys drivers (296-Export WDK),
// ntdll.dll, kernel32.dll, shcore.dll (45th), uxtheme.dll (46th), and Ring-3 tests.
// Self-contained ISO C++23: ONLY <cstdint> and <cstddef>. Zero host STL.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_IORING_VM_THEME83_MAGIC         = 0x49563833u; // 'IV83'
inline constexpr uint32_t MICA_IOCTL_DIAG_IORING83_WDK_AUDIT   = 0x00220114u;

// Disjoint Ring-0 Per-PID Handle Tags (auto-reclaimed on process exit/crash!)
inline constexpr uint64_t MICA_IORING_HANDLE_TAG               = 0x7C000000ULL;
inline constexpr uint64_t MICA_HTHEME_HANDLE_TAG               = 0x7E000000ULL;

// Canonical Windows 11 IoRing Versions, Feature Flags & OpCodes
inline constexpr uint32_t MICA_IORING_VERSION_1                = 1u;
inline constexpr uint32_t MICA_IORING_VERSION_2                = 2u;
inline constexpr uint32_t MICA_IORING_VERSION_3                = 300u;
inline constexpr uint32_t MICA_IORING_VERSION_4                = 400u;

inline constexpr uint32_t MICA_IORING_FEAT_SET_EVENT           = 0x00000002u;

inline constexpr uint32_t MICA_IORING_OP_NOP                   = 0u;
inline constexpr uint32_t MICA_IORING_OP_READ                  = 1u;
inline constexpr uint32_t MICA_IORING_OP_REGISTER_FILES        = 2u;
inline constexpr uint32_t MICA_IORING_OP_REGISTER_BUFFERS      = 3u;
inline constexpr uint32_t MICA_IORING_OP_CANCEL                = 4u;
inline constexpr uint32_t MICA_IORING_OP_WRITE                 = 5u;
inline constexpr uint32_t MICA_IORING_OP_FLUSH                 = 6u;

inline constexpr uint32_t MICA_IORING_REF_RAW                  = 0u;
inline constexpr uint32_t MICA_IORING_REF_REGISTERED           = 1u;

// Canonical Windows 10/11 Extended Virtual Memory Placeholder Flags
inline constexpr uint32_t MICA_MEM_COALESCE_PLACEHOLDERS       = 0x00000001u;
inline constexpr uint32_t MICA_MEM_PRESERVE_PLACEHOLDER        = 0x00000002u;
inline constexpr uint32_t MICA_MEM_REPLACE_PLACEHOLDER         = 0x00004000u;
inline constexpr uint32_t MICA_MEM_RESERVE_PLACEHOLDER         = 0x00040000u;

// Canonical Windows 10/11 Process DPI Awareness Values
inline constexpr uint32_t MICA_DPI_UNAWARE                     = 0u;
inline constexpr uint32_t MICA_DPI_SYSTEM_AWARE                = 1u;
inline constexpr uint32_t MICA_DPI_PER_MONITOR_AWARE           = 2u;

// Syscall 0x116 (NtIoRingVmThemeOpMica) Operations
inline constexpr uint32_t MICA_M83_OP_IORING_QUERY_CAPS        = 1u;
inline constexpr uint32_t MICA_M83_OP_IORING_CREATE            = 2u;
inline constexpr uint32_t MICA_M83_OP_IORING_GET_INFO          = 3u;
inline constexpr uint32_t MICA_M83_OP_IORING_CLOSE             = 4u;
inline constexpr uint32_t MICA_M83_OP_IORING_SET_EVENT         = 5u;
inline constexpr uint32_t MICA_M83_OP_IORING_QUEUE_SQE         = 6u;
inline constexpr uint32_t MICA_M83_OP_IORING_SUBMIT            = 7u;
inline constexpr uint32_t MICA_M83_OP_IORING_POP_CQE           = 8u;
inline constexpr uint32_t MICA_M83_OP_VM_ALLOC2                = 16u;
inline constexpr uint32_t MICA_M83_OP_VM_FREE_PLACEHOLDER      = 17u;
inline constexpr uint32_t MICA_M83_OP_VM_MAP_VIEW3             = 18u;
inline constexpr uint32_t MICA_M83_OP_VM_OFFER                 = 19u;
inline constexpr uint32_t MICA_M83_OP_VM_RECLAIM               = 20u;
inline constexpr uint32_t MICA_M83_OP_VM_DISCARD               = 21u;
inline constexpr uint32_t MICA_M83_OP_THEME_OPEN               = 32u;
inline constexpr uint32_t MICA_M83_OP_THEME_CLOSE              = 33u;
inline constexpr uint32_t MICA_M83_OP_THEME_QUERY              = 34u;
inline constexpr uint32_t MICA_M83_OP_THEME_DRAW               = 35u;
inline constexpr uint32_t MICA_M83_OP_SHCORE_SET_DPI           = 48u;
inline constexpr uint32_t MICA_M83_OP_SHCORE_GET_DPI           = 49u;

#pragma pack(push, 1)

struct MicaIoRingCaps {
    uint32_t maxVersion;
    uint32_t maxSubmissionQueueSize;
    uint32_t maxCompletionQueueSize;
    uint32_t featureFlags;
};
static_assert(sizeof(MicaIoRingCaps) == 16, "MicaIoRingCaps must be 16 bytes");

struct MicaIoRingInfo {
    uint32_t ioRingVersion;
    uint32_t requiredFlags;
    uint32_t advisoryFlags;
    uint32_t submissionQueueSize;
    uint32_t completionQueueSize;
};
static_assert(sizeof(MicaIoRingInfo) == 20, "MicaIoRingInfo must be 20 bytes");

struct MicaIoRingCqe {
    uint64_t userData;
    int32_t  resultCode; // HRESULT
    uint32_t pad0;
    uint64_t information;
};
static_assert(sizeof(MicaIoRingCqe) == 24, "MicaIoRingCqe must be 24 bytes");

struct MicaIoRingSqeWire {
    uint32_t opCode;       // MICA_IORING_OP_*
    uint32_t fileRefKind;  // 0=raw handle, 1=registered index
    uint64_t fileRefVal;   // raw HANDLE or index
    uint32_t bufRefKind;   // 0=raw ptr, 1=registered {index, offset}
    uint32_t bufOffset;    // offset within registered buffer
    uint64_t bufRefVal;    // raw VA or registered buffer index (or array VA for REG_FILES/REG_BUFFERS)
    uint32_t length;       // byte count or element count
    uint32_t flags;        // SQE/write/flush flags
    uint64_t fileOffset;   // file byte offset
    uint64_t userData;     // echoed into CQE
};
static_assert(sizeof(MicaIoRingSqeWire) == 56, "MicaIoRingSqeWire must be 56 bytes");

struct MicaIoRingVmThemeOpReq {
    uint32_t op;           // MICA_M83_OP_*
    uint32_t flags;        // allocType / freeType / opFlags
    uint64_t handle;       // HIORING / HTHEME / hSection / hWnd
    uint64_t val64;        // baseVa / fileOffset / userData
    uint64_t val64B;       // regionSize / viewSize / hEvent / endVa
    uint32_t param1;       // protect / sqSize / partId / dpiAwareness
    uint32_t param2;       // cqSize / stateId / propId / offerPriority
    uint32_t param3;       // waitOps / dpi / version
    uint32_t param4;       // timeoutMs / resultValue
    uint64_t inBufVa;      // optional user input payload VA
    uint32_t inBufBytes;
    uint32_t outBufBytes;
    uint64_t outBufVa;     // optional user output payload VA
    uint32_t outLen;
    uint32_t status;       // NTSTATUS / HRESULT
    char     className[64];
    uint8_t  reserved[112];
};
static_assert(sizeof(MicaIoRingVmThemeOpReq) == 256, "MicaIoRingVmThemeOpReq must be 256 bytes");

struct MicaIoRingVmTheme83Telemetry {
    uint32_t magic;                // MICA_IORING_VM_THEME83_MAGIC ('IV83')
    uint32_t ioRingsCreated;
    uint32_t ioRingsActive;
    uint32_t ioRingsReclaimed;
    uint32_t ioRingSqesSubmitted;
    uint32_t ioRingCqesCompleted;
    uint32_t ioRingBytesTransferred;
    uint32_t vmPlaceholdersCreated;
    uint32_t vmPlaceholdersSplit;
    uint32_t vmPlaceholdersCoalesced;
    uint32_t vmPlaceholdersReplaced;
    uint32_t vmMapView3Count;
    uint32_t vmOfferedPages;
    uint32_t vmReclaimedPages;
    uint32_t vmDiscardedPages;
    uint32_t themesOpened;
    uint32_t themesActive;
    uint32_t themesReclaimed;
    uint32_t themeDrawsTotal;
    uint32_t apOpsTotal;
    uint32_t wdkListSidCalls;
    uint32_t wdkExportCount;       // 296
    uint32_t knownDllCount;        // 46
    uint32_t apiSetCount;          // 61
};
static_assert(sizeof(MicaIoRingVmTheme83Telemetry) == 96, "MicaIoRingVmTheme83Telemetry must be 96 bytes");

struct MicaIoRingVmTheme83WdkAuditReply {
    uint32_t magic;                // MICA_IORING_VM_THEME83_MAGIC ('IV83')
    uint32_t wdkExportCount;       // 296
    uint32_t listHeadTailOk;       // ExInterlockedInsertHeadList/TailList/RemoveHeadList FIFO/LIFO order verified
    uint32_t listPopCount;         // 3 items popped in exact order
    uint32_t slistPushPopOk;       // ExInterlockedPushEntryList/PopEntryList LIFO order verified
    uint32_t slistPopCount;        // 3 items popped in exact LIFO order
    uint32_t sidValidOk;           // RtlValidSid(valid)==1 && RtlValidSid(bad)==0
    uint32_t sidLenBytes;          // RtlLengthSid(S-1-5-18)==12, RtlLengthSid(S-1-5-32-544)==16
    uint32_t sidEqualOk;           // RtlEqualSid(same)==1 && RtlEqualSid(diff)==0
    uint32_t wdkCallsTotal;
    uint32_t reserved[6];
};
static_assert(sizeof(MicaIoRingVmTheme83WdkAuditReply) == 64, "MicaIoRingVmTheme83WdkAuditReply must be 64 bytes");

#pragma pack(pop)

// Canonical Naturally-Aligned Windows NT Kernel List Nodes (LIST_ENTRY 16B & SINGLE_LIST_ENTRY 8B)
struct MicaListEntry {
    MicaListEntry* flink;
    MicaListEntry* blink;
};
static_assert(sizeof(MicaListEntry) == 16, "MicaListEntry must be 16 bytes");

struct MicaSingleListEntry {
    MicaSingleListEntry* next;
};
static_assert(sizeof(MicaSingleListEntry) == 8, "MicaSingleListEntry must be 8 bytes");

} // namespace micant::abi
