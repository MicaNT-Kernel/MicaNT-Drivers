#pragma once
// ============================================================================
// MicaNT: Canonical Milestone 99 Shared ABI — 110 Sovereign Known System32 DLLs
// (gdiplus.dll 107th, cryptui.dll 108th, t2embed.dll 109th, faultrep.dll 110th),
// 125 API-Set v6 Contracts & LANDMARK 424-EXPORT UNIQUE WDK
// (ANSI PREFIX_TABLE Pfx* + RtlAppendAsciizToString/AppendString/DuplicateUnicode)!
// (include/micant/shared/abi/gdip_cui_t2e_frep99.hpp)
//
// Zero host STL dependencies. Shared cleanly across ntoskrnl.exe, .sys drivers,
// System32 Known DLLs, and Ring-3 tests.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M99_MAGIC                = 0x4D393930u; // 'M990'
inline constexpr uint32_t MICA_IOCTL_DIAG_M99_WDK_AUDIT = 0x00220154u;

// Disjoint per-PID kernel handle tags (zero collision with M32..M98 tags 0x10..0xDA)
inline constexpr uint64_t MICA_GDIP_HANDLE_TAG = 0xDC000000ULL;
inline constexpr uint64_t MICA_T2E_HANDLE_TAG  = 0xDE000000ULL;
inline constexpr uint64_t MICA_FREP_HANDLE_TAG = 0xE0000000ULL;

// SSN 0x136: NtGdipCuiT2eFrepOpMica operation codes
inline constexpr uint32_t MICA_M99_OP_GDIP_STARTUP  = 1u;
inline constexpr uint32_t MICA_M99_OP_GDIP_SHUTDOWN = 2u;
inline constexpr uint32_t MICA_M99_OP_GDIP_NOTE_OP  = 3u;
inline constexpr uint32_t MICA_M99_OP_CUI_NOTE_OP   = 4u;
inline constexpr uint32_t MICA_M99_OP_T2E_LOAD      = 5u;
inline constexpr uint32_t MICA_M99_OP_T2E_DELETE    = 6u;
inline constexpr uint32_t MICA_M99_OP_FREP_OPEN     = 7u;
inline constexpr uint32_t MICA_M99_OP_FREP_CLOSE    = 8u;
inline constexpr uint32_t MICA_M99_OP_FREP_ADD_EXCL = 9u;
inline constexpr uint32_t MICA_M99_OP_FREP_REPORT   = 10u;

// Authentic NT Kernel ANSI PREFIX_TABLE_ENTRY (48 B) & PREFIX_TABLE (32 B)
struct MicaPrefixTableEntry {
    int16_t               nodeTypeCode; // 0x0201
    int16_t               nameLength;
    uint32_t              reserved;
    MicaPrefixTableEntry* nextPrefixTree;
    MicaPrefixTableEntry* prevEntry;
    const void*           prefix;       // const MicaDdkAnsiString*
    uint64_t              userContext;
    uint64_t              reserved2;
};
static_assert(sizeof(MicaPrefixTableEntry) == 48u, "MicaPrefixTableEntry must be 48 bytes");

struct MicaPrefixTable {
    int16_t               nodeTypeCode; // 0x0200
    int16_t               nameLength;
    uint32_t              reserved;
    MicaPrefixTableEntry* nextPrefixTree;
    MicaPrefixTableEntry* lastNextEntry;
    uint64_t              reserved2;
};
static_assert(sizeof(MicaPrefixTable) == 32u, "MicaPrefixTable must be 32 bytes");

struct MicaGdipCuiT2eFrepOpReq {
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
static_assert(sizeof(MicaGdipCuiT2eFrepOpReq) == 256u, "MicaGdipCuiT2eFrepOpReq must be 256 bytes");

struct MicaM99Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t gdipTokensActive;
    uint32_t gdipOpsTotal;
    uint32_t cuiOpsTotal;
    uint32_t t2eFontsActive;
    uint32_t t2eOpsTotal;
    uint32_t frepHandlesActive;
    uint32_t frepOpsTotal;
    uint32_t reclaimedGdip;
    uint32_t reclaimedT2e;
    uint32_t reclaimedFrep;
    uint32_t apOpsTotal;
    uint32_t wdkPfxCalls;
    uint32_t reserved[8];
};
static_assert(sizeof(MicaM99Telemetry) == 96u, "MicaM99Telemetry must be 96 bytes");

struct MicaM99WdkAuditReply {
    uint32_t magic;
    uint32_t wdkExportCount;
    uint32_t pfxInsertFindOk;
    uint32_t pfxEnumRemoveOk;
    uint32_t appendStringOk;
    uint32_t duplicateUnicodeOk;
    uint32_t entriesEnumerated;
    uint32_t dupLengthBytes;
    uint32_t wdkCallsTotal;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM99WdkAuditReply) == 64u, "MicaM99WdkAuditReply must be 64 bytes");

} // namespace micant::abi
