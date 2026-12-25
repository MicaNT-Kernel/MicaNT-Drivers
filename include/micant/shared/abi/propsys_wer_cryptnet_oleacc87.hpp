#pragma once
// ============================================================================
// MicaNT: Canonical Freestanding Windows NT Property System (propsys.dll 59th),
//         Windows Error Reporting (wer.dll 60th),
//         CryptoAPI Network Retrieval (cryptnet.dll 61st),
//         Active Accessibility / MSAA (oleacc.dll 62nd),
//         & Landmark 328-Export WDK AVL Generic Table / UNIX Time ABI
//         (Milestone 87)
// (include/micant/shared/abi/propsys_wer_cryptnet_oleacc87.hpp)
//
// Self-contained ISO C++23: ONLY <cstdint> and <cstddef>. Zero host STL.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M87_MAGIC                  = 0x4D383730u; // 'M870'
inline constexpr uint32_t MICA_IOCTL_DIAG_M87_WDK_AUDIT   = 0x00220124u;

// Disjoint Ring-0 Per-PID Handle Tags (4-point exit/crash auto-reclaimed!)
inline constexpr uint64_t MICA_PROPSYS_HANDLE_TAG         = 0x92000000ULL;
inline constexpr uint64_t MICA_WER_HANDLE_TAG             = 0x94000000ULL;
inline constexpr uint64_t MICA_OLEACC_HANDLE_TAG          = 0x96000000ULL;

// Syscall 0x11E (NtPropWerCryptAccOpMica) Operations
inline constexpr uint32_t MICA_M87_OP_PROP_CREATE_STORE   = 1u;
inline constexpr uint32_t MICA_M87_OP_PROP_CLOSE_STORE    = 2u;
inline constexpr uint32_t MICA_M87_OP_PROP_SET_VALUE      = 3u;
inline constexpr uint32_t MICA_M87_OP_PROP_GET_VALUE      = 4u;
inline constexpr uint32_t MICA_M87_OP_PROP_GET_COUNT      = 5u;
inline constexpr uint32_t MICA_M87_OP_PROP_GET_AT         = 6u;
inline constexpr uint32_t MICA_M87_OP_PROP_COMMIT         = 7u;

inline constexpr uint32_t MICA_M87_OP_WER_CREATE          = 16u;
inline constexpr uint32_t MICA_M87_OP_WER_SET_PARAM       = 17u;
inline constexpr uint32_t MICA_M87_OP_WER_ADD_DUMP        = 18u;
inline constexpr uint32_t MICA_M87_OP_WER_SUBMIT          = 19u;
inline constexpr uint32_t MICA_M87_OP_WER_CLOSE           = 20u;
inline constexpr uint32_t MICA_M87_OP_WER_REG_MEMBLK      = 21u;
inline constexpr uint32_t MICA_M87_OP_WER_UNREG_MEMBLK    = 22u;

inline constexpr uint32_t MICA_M87_OP_CNET_RETRIEVE       = 32u;
inline constexpr uint32_t MICA_M87_OP_CNET_FLUSH_CACHE    = 33u;
inline constexpr uint32_t MICA_M87_OP_CNET_CANCEL_REG     = 34u;

inline constexpr uint32_t MICA_M87_OP_ACC_CREATE          = 48u;
inline constexpr uint32_t MICA_M87_OP_ACC_CLOSE           = 49u;
inline constexpr uint32_t MICA_M87_OP_ACC_SET_PROP        = 50u;
inline constexpr uint32_t MICA_M87_OP_ACC_GET_PROP        = 51u;

// Canonical Win64 RTL_GENERIC_COMPARE_RESULTS & RTL_AVL_TABLE (natural alignment)
inline constexpr uint32_t MICA_RTL_GENERIC_LESS_THAN      = 0u;
inline constexpr uint32_t MICA_RTL_GENERIC_GREATER_THAN   = 1u;
inline constexpr uint32_t MICA_RTL_GENERIC_EQUAL          = 2u;

struct MicaRtlBalancedLinks {
    MicaRtlBalancedLinks* parent;
    MicaRtlBalancedLinks* leftChild;
    MicaRtlBalancedLinks* rightChild;
    int8_t                balance; // -1, 0, +1
    uint8_t               reserved[7];
};
static_assert(sizeof(MicaRtlBalancedLinks) == 32, "MicaRtlBalancedLinks must be 32 bytes");

struct MicaRtlAvlTable;

using MicaRtlAvlCompareRoutine  = uint32_t (*)(MicaRtlAvlTable* table, void* firstStruct, void* secondStruct) noexcept;
using MicaRtlAvlAllocateRoutine = void*    (*)(MicaRtlAvlTable* table, uint32_t byteSize) noexcept;
using MicaRtlAvlFreeRoutine     = void     (*)(MicaRtlAvlTable* table, void* buffer) noexcept;

struct MicaRtlAvlTable {
    MicaRtlBalancedLinks      balancedRoot; // rightChild points to tree root
    void*                     orderedPointer;
    uint32_t                  whichOrderedElement;
    uint32_t                  numberGenericTableElements;
    uint32_t                  depthOfTree;
    uint32_t                  reserved0;
    MicaRtlAvlCompareRoutine  compareRoutine;
    MicaRtlAvlAllocateRoutine allocateRoutine;
    MicaRtlAvlFreeRoutine     freeRoutine;
    void*                     tableContext;
};
static_assert(sizeof(MicaRtlAvlTable) == 88, "MicaRtlAvlTable must be 88 bytes");

#pragma pack(push, 1)

struct MicaPropWerCryptAccOpReq {
    uint32_t op;            // MICA_M87_OP_*
    uint32_t flags;         // WER / CryptNet / OleAcc flags
    uint64_t handle;        // Primary handle (PropStore / HREPORT / IAccessible)
    uint64_t handle2;       // Secondary handle (HWND / memBlockAddr)
    uint32_t param1;        // propId / repType / paramIdx / oidKind / accPropKind / memBlockSize
    uint32_t param2;        // vt / submitResult / accU32Val / outPid
    uint32_t param3;        // u32Val / cacheHit / flushedCount
    uint32_t status;        // Win32 error (0 = ERROR_SUCCESS)
    uint64_t inBufVa;       // Optional user input payload VA
    uint32_t inBufBytes;
    uint32_t outBufBytes;
    uint64_t outBufVa;      // Optional user output payload VA (DER cert/CRL payload)
    uint32_t outLen;
    uint32_t reserved0;
    uint8_t  guid[16];      // PROPERTYKEY fmtid (16 bytes)
    char     textA[96];     // Property value / WER eventType or paramName / URL / Acc string
    char     textB[72];     // WER paramValue / extra
};
static_assert(sizeof(MicaPropWerCryptAccOpReq) == 256, "MicaPropWerCryptAccOpReq must be 256 bytes");

struct MicaM87Telemetry {
    uint32_t magic;                  // MICA_M87_MAGIC ('M870')
    uint32_t propStoresOpened;
    uint32_t propStoresActive;
    uint32_t propStoresReclaimed;
    uint32_t propSetsTotal;
    uint32_t propCommitsTotal;
    uint32_t werReportsOpened;
    uint32_t werReportsActive;
    uint32_t werReportsReclaimed;
    uint32_t werReportsSubmitted;
    uint32_t werMemBlocksActive;
    uint32_t cryptNetRetrievals;
    uint32_t cryptNetCacheHits;
    uint32_t cryptNetFlushes;
    uint32_t oleAccObjsOpened;
    uint32_t oleAccObjsActive;
    uint32_t oleAccObjsReclaimed;
    uint32_t oleAccPropUpdates;
    uint32_t apOpsTotal;
    uint32_t wdkAvlTimeCalls;
    uint32_t wdkExportCount;         // 328
    uint32_t knownDllCount;          // 62
    uint32_t apiSetCount;            // 77
    uint32_t reserved0;
};
static_assert(sizeof(MicaM87Telemetry) == 96, "MicaM87Telemetry must be 96 bytes");

struct MicaM87WdkAuditReply {
    uint32_t magic;                  // MICA_M87_MAGIC ('M870')
    uint32_t wdkExportCount;         // 328
    uint32_t avlInitEmptyOk;         // RtlInitializeGenericTableAvl + RtlIsGenericTableEmptyAvl
    uint32_t avlInsertLookupOk;      // RtlInsertElementGenericTableAvl (15 keys + dup) + RtlLookup
    uint32_t avlBalanceHeightOk;     // Depth <= 5 for 15 ascending keys (proves true AVL rotations!)
    uint32_t avlDeleteOk;            // RtlDeleteElementGenericTableAvl (root + leaf + interior)
    uint32_t avlCountFinal;          // Exact remaining element count
    uint32_t avlDepthPeak;           // Observed AVL tree depth on 15 sorted inserts (4!)
    uint32_t timeRoundtripOk;        // RtlSecondsSince1970ToTime <-> RtlTimeToSecondsSince1970
    uint32_t timeEpochCheckOk;       // 1970-01-01 == 116444736000000000 & pre-1970 rejected
    uint32_t wdkCallsTotal;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM87WdkAuditReply) == 64, "MicaM87WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
