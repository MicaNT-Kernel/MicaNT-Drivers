#pragma once
// ============================================================================
// MicaNT: Canonical Milestone 93 Shared ABI — Direct3D Shader Compiler
// (d3dcompiler_47.dll 83rd), XmlLite Pull Parser/Writer (xmllite.dll 84th),
// Filter Manager User Library (fltlib.dll 85th), WFP Firewall Client
// (fwpuclnt.dll 86th), LANDMARK 101 API-Set v6 Contracts & Landmark 376-WDK
// (include/micant/shared/abi/d3dc_xml_flt_wfp93.hpp)
//
// Zero host STL dependencies. Shared cleanly across ntoskrnl.exe, .sys drivers,
// System32 Known DLLs, and Ring-3 tests.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M93_MAGIC                = 0x4D393330u; // 'M930'
inline constexpr uint32_t MICA_IOCTL_DIAG_M93_WDK_AUDIT = 0x0022013Cu;

// Disjoint per-PID kernel handle tags (zero collision with M32..M92 tags 0x10..0xB4)
inline constexpr uint64_t MICA_FLTLIB_HANDLE_TAG = 0xB6000000ULL;
inline constexpr uint64_t MICA_WFP_HANDLE_TAG    = 0xB8000000ULL;
inline constexpr uint64_t MICA_D3DC_HANDLE_TAG   = 0xBA000000ULL;

// SSN 0x12A: NtD3dcXmlFltWfpOpMica operation codes
inline constexpr uint32_t MICA_M93_OP_D3DC_NOTE_COMPILE   = 1u;
inline constexpr uint32_t MICA_M93_OP_XML_NOTE_PARSE      = 2u;
inline constexpr uint32_t MICA_M93_OP_FLT_CONNECT_PORT    = 3u;
inline constexpr uint32_t MICA_M93_OP_FLT_SEND_MSG        = 4u;
inline constexpr uint32_t MICA_M93_OP_FLT_FIND_FIRST      = 5u;
inline constexpr uint32_t MICA_M93_OP_FLT_CLOSE_HANDLE    = 6u;
inline constexpr uint32_t MICA_M93_OP_WFP_OPEN_ENGINE     = 7u;
inline constexpr uint32_t MICA_M93_OP_WFP_CLOSE_ENGINE    = 8u;
inline constexpr uint32_t MICA_M93_OP_WFP_TX_BEGIN        = 9u;
inline constexpr uint32_t MICA_M93_OP_WFP_TX_COMMIT       = 10u;
inline constexpr uint32_t MICA_M93_OP_WFP_TX_ABORT        = 11u;
inline constexpr uint32_t MICA_M93_OP_WFP_FILTER_ADD      = 12u;
inline constexpr uint32_t MICA_M93_OP_WFP_FILTER_DELETE   = 13u;
inline constexpr uint32_t MICA_M93_OP_D3DC_ALLOC_CTX      = 14u;
inline constexpr uint32_t MICA_M93_OP_D3DC_FREE_CTX       = 15u;

// Authentic Windows NT RTL_DYNAMIC_HASH_TABLE ABI (Landmark 376-Export WDK)
struct MicaRtlHashEntry {
    MicaRtlHashEntry* flink;
    MicaRtlHashEntry* blink;
    uint64_t          signature;
};
static_assert(sizeof(MicaRtlHashEntry) == 24u, "MicaRtlHashEntry must be 24 bytes");

struct MicaRtlHashContext {
    MicaRtlHashEntry* chainHead;
    MicaRtlHashEntry* prevLinkage;
    uint64_t          signature;
};
static_assert(sizeof(MicaRtlHashContext) == 24u, "MicaRtlHashContext must be 24 bytes");

struct MicaRtlHashEnumerator {
    MicaRtlHashEntry  hashEntry;
    uint32_t          bucketIndex;
    uint32_t          pad;
};
static_assert(sizeof(MicaRtlHashEnumerator) == 32u, "MicaRtlHashEnumerator must be 32 bytes");

struct MicaRtlDynamicHashTable {
    uint32_t          flags;
    uint32_t          shift;
    uint32_t          tableSize;
    uint32_t          pivot;
    uint32_t          divisorMask;
    uint32_t          numEntries;
    uint32_t          nonEmptyBuckets;
    uint32_t          numEnumerators;
    MicaRtlHashEntry* directory; // points to tableSize bucket heads (HMB-allocated)
    uint64_t          reserved[3];
};
static_assert(sizeof(MicaRtlDynamicHashTable) == 64u, "MicaRtlDynamicHashTable must be 64 bytes");

struct MicaD3dcXmlFltWfpOpReq {
    uint32_t op;
    uint32_t status;
    uint64_t handle;
    uint64_t handle2;
    uint32_t param1;
    uint32_t param2;
    uint32_t outVal1;
    uint32_t outVal2;
    uint64_t val64;
    char     text[96];
    char     extra[112];
};
static_assert(sizeof(MicaD3dcXmlFltWfpOpReq) == 256u, "MicaD3dcXmlFltWfpOpReq must be 256 bytes");

struct MicaM93Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t d3dcCompilesTotal;
    uint32_t d3dcCtxActive;
    uint32_t xmlParsesTotal;
    uint32_t fltHandlesActive;
    uint32_t fltMessagesTotal;
    uint32_t wfpEnginesActive;
    uint32_t wfpFiltersActive;
    uint32_t wfpFiltersTotal;
    uint32_t wfpTxCommitted;
    uint32_t reclaimedFlt;
    uint32_t reclaimedWfp;
    uint32_t reclaimedD3dc;
    uint32_t apOpsTotal;
    uint32_t wdkHashTableCalls;
    uint32_t reserved[6];
};
static_assert(sizeof(MicaM93Telemetry) == 96u, "MicaM93Telemetry must be 96 bytes");

struct MicaM93WdkAuditReply {
    uint32_t magic;
    uint32_t wdkExportCount;
    uint32_t createDeleteOk;
    uint32_t insertLookupOk;
    uint32_t removeOk;
    uint32_t enumOk;
    uint32_t insertedCount;
    uint32_t enumeratedCount;
    uint32_t finalCount;
    uint32_t wdkCallsTotal;
    uint32_t reserved[6];
};
static_assert(sizeof(MicaM93WdkAuditReply) == 64u, "MicaM93WdkAuditReply must be 64 bytes");

} // namespace micant::abi
