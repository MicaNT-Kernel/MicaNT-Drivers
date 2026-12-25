#pragma once
// ============================================================================
// MicaNT: Canonical Milestone 98 Shared ABI — 106 Sovereign Known System32 DLLs
// (esent.dll 103rd, tdh.dll 104th, dxva2.dll 105th, windowscodecs.dll 106th),
// 121 API-Set v6 Contracts & LANDMARK 416-EXPORT UNIQUE WDK
// (UNICODE_PREFIX_TABLE + RtlUnicodeStringToInt64/FindChar/CreateFromAsciiz)!
// (include/micant/shared/abi/ese_tdh_dxva_wic98.hpp)
//
// Zero host STL dependencies. Shared cleanly across ntoskrnl.exe, .sys drivers,
// System32 Known DLLs, and Ring-3 tests.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M98_MAGIC                = 0x4D393830u; // 'M980'
inline constexpr uint32_t MICA_IOCTL_DIAG_M98_WDK_AUDIT = 0x00220150u;

// Disjoint per-PID kernel handle tags (zero collision with M32..M97 tags 0x10..0xD4)
inline constexpr uint64_t MICA_ESENT_HANDLE_TAG = 0xD6000000ULL;
inline constexpr uint64_t MICA_DXVA2_HANDLE_TAG = 0xD8000000ULL;
inline constexpr uint64_t MICA_WIC_HANDLE_TAG   = 0xDA000000ULL;

// SSN 0x134: NtEseTdhDxvaWicOpMica operation codes
inline constexpr uint32_t MICA_M98_OP_ESE_CREATE_INST = 1u;
inline constexpr uint32_t MICA_M98_OP_ESE_TERM_INST   = 2u;
inline constexpr uint32_t MICA_M98_OP_ESE_PUT_ROW     = 3u;
inline constexpr uint32_t MICA_M98_OP_ESE_GET_ROW     = 4u;
inline constexpr uint32_t MICA_M98_OP_TDH_ENUM        = 5u;
inline constexpr uint32_t MICA_M98_OP_DXVA_OPEN_MON   = 6u;
inline constexpr uint32_t MICA_M98_OP_DXVA_CLOSE_MON  = 7u;
inline constexpr uint32_t MICA_M98_OP_DXVA_GET_BRIGHT = 8u;
inline constexpr uint32_t MICA_M98_OP_DXVA_SET_BRIGHT = 9u;
inline constexpr uint32_t MICA_M98_OP_WIC_OPEN_CTX    = 10u;
inline constexpr uint32_t MICA_M98_OP_WIC_CLOSE_CTX   = 11u;
inline constexpr uint32_t MICA_M98_OP_WIC_NOTE_OP     = 12u;

// Authentic NT Kernel UNICODE_PREFIX_TABLE_ENTRY (48 B) & UNICODE_PREFIX_TABLE (32 B)
struct MicaUnicodePrefixEntry {
    int16_t                 nodeTypeCode; // 0x0801
    int16_t                 nameLength;   // Element count in path
    uint32_t                reserved;
    MicaUnicodePrefixEntry* nextPrefixTree;
    MicaUnicodePrefixEntry* caseMatch;
    MicaUnicodePrefixEntry* prevEntry;
    const void*             prefix;       // const MicaDdkUnicodeString*
    uint64_t                userContext;
};
static_assert(sizeof(MicaUnicodePrefixEntry) == 48u, "MicaUnicodePrefixEntry must be 48 bytes");

struct MicaUnicodePrefixTable {
    int16_t                 nodeTypeCode; // 0x0800
    int16_t                 nameLength;   // Entry count
    uint32_t                reserved;
    MicaUnicodePrefixEntry* nextPrefixTree;
    MicaUnicodePrefixEntry* lastNextEntry;
    uint64_t                reserved2;
};
static_assert(sizeof(MicaUnicodePrefixTable) == 32u, "MicaUnicodePrefixTable must be 32 bytes");

struct MicaEseTdhDxvaWicOpReq {
    uint32_t op;
    uint32_t status;
    uint64_t handle;
    uint64_t handle2;
    uint32_t param1;
    uint32_t param2;
    uint32_t outVal1;
    uint32_t outVal2;
    uint64_t val64;
    uint8_t  payload[96];
    char     text[112];
};
static_assert(sizeof(MicaEseTdhDxvaWicOpReq) == 256u, "MicaEseTdhDxvaWicOpReq must be 256 bytes");

struct MicaM98Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t eseInstsActive;
    uint32_t eseOpsTotal;
    uint32_t tdhQueriesTotal;
    uint32_t dxvaHandlesActive;
    uint32_t dxvaOpsTotal;
    uint32_t wicHandlesActive;
    uint32_t wicOpsTotal;
    uint32_t reclaimedEse;
    uint32_t reclaimedDxva;
    uint32_t reclaimedWic;
    uint32_t apOpsTotal;
    uint32_t wdkPrefixCalls;
    uint32_t reserved[8];
};
static_assert(sizeof(MicaM98Telemetry) == 96u, "MicaM98Telemetry must be 96 bytes");

struct MicaM98WdkAuditReply {
    uint32_t magic;
    uint32_t wdkExportCount;
    uint32_t prefixInsertFindOk;
    uint32_t prefixEnumRemoveOk;
    uint32_t strToInt64Ok;
    uint32_t findCharCreateOk;
    uint32_t entriesEnumerated;
    int64_t  parsedInt64;
    uint32_t wdkCallsTotal;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaM98WdkAuditReply) == 64u, "MicaM98WdkAuditReply must be 64 bytes");

} // namespace micant::abi
