#pragma once
// ============================================================================
// MicaNT: Milestone 105 Shared ABI — Extended 16-Bit Handle-Tag Subspace (0xFFxx)
//   134 Sovereign Known System32 DLLs:
//     avicap32.dll (131st), shfolder.dll (132nd),
//     url.dll      (133rd), rasdlg.dll   (134th)
//   149 API-Sets & LANDMARK 472-Export Unique WDK!
// Zero host STL dependencies. Binary-exact freestanding ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M105_MAGIC = 0x4D313035u; // 'M105'
inline constexpr uint32_t MICA_IOCTL_DIAG_M105_WDK_AUDIT = 0x0022016Cu;

// Milestone 105: Extended 16-Bit Per-PID Ring-0 Handle-Tag Subspace (0xFF01..0xFFFE)
// Allows 254 additional disjoint handle tags with zero collision against legacy 8-bit tags!
inline constexpr uint64_t MICA_EXT_HANDLE_TAG_PREFIX = 0xFF000000ULL;
inline constexpr uint64_t MICA_AVICAP_HANDLE_TAG     = 0xFF010000ULL;
inline constexpr uint64_t MICA_URL_HANDLE_TAG        = 0xFF020000ULL;
inline constexpr uint64_t MICA_RASDLG_HANDLE_TAG     = 0xFF030000ULL;

// Op codes for NtAviShfUrlRasOpMica (SSN 0x142)
inline constexpr uint32_t MICA_M105_OP_AVICAP_OPEN   = 1u;
inline constexpr uint32_t MICA_M105_OP_AVICAP_CLOSE  = 2u;
inline constexpr uint32_t MICA_M105_OP_AVICAP_NOTE   = 3u;
inline constexpr uint32_t MICA_M105_OP_SHF_QUERY     = 4u;
inline constexpr uint32_t MICA_M105_OP_URL_OPEN      = 5u;
inline constexpr uint32_t MICA_M105_OP_URL_CLOSE     = 6u;
inline constexpr uint32_t MICA_M105_OP_URL_NOTE      = 7u;
inline constexpr uint32_t MICA_M105_OP_RASDLG_OPEN   = 8u;
inline constexpr uint32_t MICA_M105_OP_RASDLG_CLOSE  = 9u;
inline constexpr uint32_t MICA_M105_OP_RASDLG_NOTE   = 10u;

#pragma pack(push, 1)

struct MicaAclRevisionInfo {
    uint32_t aclRevision;
};
static_assert(sizeof(MicaAclRevisionInfo) == 4u, "MicaAclRevisionInfo must be 4 bytes");

struct MicaAclSizeInfo {
    uint32_t aceCount;
    uint32_t aclBytesInUse;
    uint32_t aclBytesFree;
};
static_assert(sizeof(MicaAclSizeInfo) == 12u, "MicaAclSizeInfo must be 12 bytes");

struct MicaAviShfUrlRasOpReq {
    uint32_t magic;
    uint32_t op;
    uint32_t flags;
    uint32_t arg0;
    uint64_t handle;
    uint64_t val64;
    uint64_t result0;
    uint32_t statusOut;
    uint32_t outCount;
    char     text[208];
};
static_assert(sizeof(MicaAviShfUrlRasOpReq) == 256u, "MicaAviShfUrlRasOpReq must be 256 bytes");

struct MicaM105Telemetry {
    uint32_t magic;
    uint32_t knownDllCount;
    uint32_t apiSetCount;
    uint32_t wdkExportCount;
    uint32_t avicapOps;
    uint32_t shfolderOps;
    uint32_t urlOps;
    uint32_t rasdlgOps;
    uint32_t avicapHandlesActive;
    uint32_t urlHandlesActive;
    uint32_t rasdlgHandlesActive;
    uint32_t reclaimedAvicap;
    uint32_t reclaimedUrl;
    uint32_t reclaimedRasdlg;
    uint32_t apOpsTotal;
    uint32_t wdkFragAclMathCalls;
    uint32_t reserved[8];
};
static_assert(sizeof(MicaM105Telemetry) == 96u, "MicaM105Telemetry must be 96 bytes");

struct MicaM105WdkAuditReply {
    uint32_t magic;
    uint32_t statusCode;
    uint32_t fragBytesOut;
    uint32_t fragMatchOk;
    uint32_t aclAceCount;
    uint32_t aclBytesInUse;
    uint32_t aclRevAfterSet;
    uint32_t mathChecksOk;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint32_t reserved[6];
};
static_assert(sizeof(MicaM105WdkAuditReply) == 64u, "MicaM105WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
