#pragma once
// ============================================================================
// MicaNT: Canonical Freestanding Windows NT ConfigMgr (cfgmgr32.dll 47th),
//         USB HID (hid.dll 48th), Authz Access-Check (authz.dll 49th),
//         Performance Data Helper (pdh.dll 50th — Landmark 50 Known DLLs!),
//         & Landmark 304-Export WDK Security/SID/ACL ABI (Milestone 84)
// (include/micant/shared/abi/cfg_hid_authz_pdh84.hpp)
//
// Self-contained ISO C++23: ONLY <cstdint> and <cstddef>. Zero host STL.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M84_MAGIC                  = 0x4D383430u; // 'M840'
inline constexpr uint32_t MICA_IOCTL_DIAG_M84_WDK_AUDIT   = 0x00220118u;

// Disjoint Ring-0 Per-PID Handle Tags (auto-reclaimed on exit/crash; avoids 0x80000000 HKEY_*)
inline constexpr uint64_t MICA_AUTHZ_HANDLE_TAG           = 0x82000000ULL;
inline constexpr uint64_t MICA_PDH_HANDLE_TAG             = 0x84000000ULL;

// Canonical ConfigMgr (CM_*) Return Codes
inline constexpr uint32_t MICA_CR_SUCCESS                 = 0x00000000u;
inline constexpr uint32_t MICA_CR_NO_SUCH_DEVNODE         = 0x0000000Du;
inline constexpr uint32_t MICA_CR_INVALID_DEVNODE         = 0x00000005u;
inline constexpr uint32_t MICA_CR_INVALID_POINTER         = 0x00000003u;
inline constexpr uint32_t MICA_CR_BUFFER_SMALL            = 0x0000001Au;
inline constexpr uint32_t MICA_CR_NO_SUCH_VALUE           = 0x00000025u;

// Canonical HID Status
inline constexpr uint32_t MICA_HIDP_STATUS_SUCCESS        = 0x00110000u;

// Canonical PDH Format Flags
inline constexpr uint32_t MICA_PDH_FMT_LONG               = 0x00000100u;
inline constexpr uint32_t MICA_PDH_FMT_DOUBLE             = 0x00000200u;
inline constexpr uint32_t MICA_PDH_FMT_LARGE              = 0x00000400u;

// Canonical NT Security Descriptor / ACL Constants (namespaced M84 to avoid collision with security.hpp)
inline constexpr uint8_t  MICA_M84_ACL_REVISION               = 2u;
inline constexpr uint8_t  MICA_M84_ACCESS_ALLOWED_ACE_TYPE    = 0u;
inline constexpr uint8_t  MICA_M84_ACCESS_DENIED_ACE_TYPE     = 1u;
inline constexpr uint8_t  MICA_M84_SD_REVISION                = 1u;
inline constexpr uint16_t MICA_M84_SE_DACL_PRESENT            = 0x0004u;
inline constexpr uint16_t MICA_M84_SE_DACL_DEFAULTED          = 0x0008u;

// Syscall 0x118 (NtCfgHidAuthzPdhOpMica) Operations
inline constexpr uint32_t MICA_M84_OP_CM_LOCATE           = 1u;
inline constexpr uint32_t MICA_M84_OP_CM_GET_CHILD        = 2u;
inline constexpr uint32_t MICA_M84_OP_CM_GET_SIBLING      = 3u;
inline constexpr uint32_t MICA_M84_OP_CM_GET_PARENT       = 4u;
inline constexpr uint32_t MICA_M84_OP_CM_GET_STATUS       = 5u;
inline constexpr uint32_t MICA_M84_OP_CM_GET_DEV_ID       = 6u;
inline constexpr uint32_t MICA_M84_OP_CM_GET_ID_LIST      = 7u;
inline constexpr uint32_t MICA_M84_OP_CM_GET_PROP         = 8u;

inline constexpr uint32_t MICA_M84_OP_HID_QUERY_ATTRS     = 16u;
inline constexpr uint32_t MICA_M84_OP_HID_GET_CAPS        = 17u;
inline constexpr uint32_t MICA_M84_OP_HID_GET_STRING      = 18u;

inline constexpr uint32_t MICA_M84_OP_AUTHZ_INIT_RM       = 32u;
inline constexpr uint32_t MICA_M84_OP_AUTHZ_FREE_RM       = 33u;
inline constexpr uint32_t MICA_M84_OP_AUTHZ_INIT_CTX_SID  = 34u;
inline constexpr uint32_t MICA_M84_OP_AUTHZ_INIT_CTX_TOK  = 35u;
inline constexpr uint32_t MICA_M84_OP_AUTHZ_FREE_CTX      = 36u;
inline constexpr uint32_t MICA_M84_OP_AUTHZ_ACCESS_CHECK  = 37u;

inline constexpr uint32_t MICA_M84_OP_PDH_OPEN_QUERY      = 48u;
inline constexpr uint32_t MICA_M84_OP_PDH_CLOSE_QUERY     = 49u;
inline constexpr uint32_t MICA_M84_OP_PDH_ADD_COUNTER     = 50u;
inline constexpr uint32_t MICA_M84_OP_PDH_REMOVE_COUNTER  = 51u;
inline constexpr uint32_t MICA_M84_OP_PDH_COLLECT         = 52u;
inline constexpr uint32_t MICA_M84_OP_PDH_GET_FMT_VALUE   = 53u;
inline constexpr uint32_t MICA_M84_OP_PDH_VALIDATE_PATH   = 54u;

#pragma pack(push, 1)

struct MicaCfgHidAuthzPdhOpReq {
    uint32_t op;            // MICA_M84_OP_*
    uint32_t flags;         // CM / Authz / PDH flags
    uint64_t handle;        // Authz RM/Ctx or PDH Query/Counter or HID handle
    uint64_t handle2;       // secondary handle (RM for InitCtx, Counter for AddCounter)
    uint64_t val64;         // result integer / counter value / double bits
    uint64_t val64B;        // secondary 64-bit value
    uint32_t param1;        // devInst / desiredAccess / fmt / stringKind
    uint32_t param2;        // outDevInst / grantedAccess / status / vidPid
    uint32_t param3;        // problemNum / error / propId
    uint32_t param4;        // extra result / version
    uint64_t inBufVa;       // optional user input payload VA (SID / flattened ACL)
    uint32_t inBufBytes;
    uint32_t outBufBytes;
    uint64_t outBufVa;      // optional user output payload VA (devId / multi-sz / HIDP_CAPS)
    uint32_t outLen;
    uint32_t status;        // CONFIGRET / NTSTATUS / Win32 / PDH_STATUS
    char     pathA[96];     // DevInst ID / RM name / PDH counter path
    uint8_t  reserved[72];
};
static_assert(sizeof(MicaCfgHidAuthzPdhOpReq) == 256, "MicaCfgHidAuthzPdhOpReq must be 256 bytes");

struct MicaCfgHidAuthzPdh84Telemetry {
    uint32_t magic;                // MICA_M84_MAGIC ('M840')
    uint32_t cmNodesTotal;
    uint32_t cmQueriesTotal;
    uint32_t hidDevicesLive;
    uint32_t hidQueriesTotal;
    uint32_t authzRmOpened;
    uint32_t authzRmActive;
    uint32_t authzRmReclaimed;
    uint32_t authzCtxOpened;
    uint32_t authzCtxActive;
    uint32_t authzCtxReclaimed;
    uint32_t authzChecksTotal;
    uint32_t authzChecksAllowed;
    uint32_t authzChecksDenied;
    uint32_t pdhQueriesOpened;
    uint32_t pdhQueriesActive;
    uint32_t pdhQueriesReclaimed;
    uint32_t pdhCountersActive;
    uint32_t pdhCollectionsTotal;
    uint32_t apOpsTotal;
    uint32_t wdkAclSidCalls;
    uint32_t wdkExportCount;       // 304
    uint32_t knownDllCount;        // 50 (Landmark 50 Known DLLs!)
    uint32_t apiSetCount;          // 65
};
static_assert(sizeof(MicaCfgHidAuthzPdh84Telemetry) == 96, "MicaCfgHidAuthzPdh84Telemetry must be 96 bytes");

struct MicaM84WdkAuditReply {
    uint32_t magic;                // MICA_M84_MAGIC ('M840')
    uint32_t wdkExportCount;       // 304
    uint32_t sidBuildOk;           // RtlLengthRequiredSid/RtlInitializeSid/RtlSubAuthoritySid
    uint32_t sidLengthBytes;       // 16 (S-1-5-32-544)
    uint32_t aclCreateOk;          // RtlCreateAcl + RtlAddAccessAllowedAce x2
    uint32_t aceCount;             // 2
    uint32_t sdBuildOk;            // RtlCreateSecurityDescriptor + RtlSetDaclSecurityDescriptor + RtlValidSecurityDescriptor
    uint32_t sdControlFlags;       // 0x0004 (SE_DACL_PRESENT)
    uint32_t wdkCallsTotal;
    uint32_t reserved[7];
};
static_assert(sizeof(MicaM84WdkAuditReply) == 64, "MicaM84WdkAuditReply must be 64 bytes");

#pragma pack(pop)

// Canonical Naturally-Aligned Win64 NT Kernel Security / SID / ACL / SD Structures
struct MicaSidIdentifierAuthority {
    uint8_t value[6];
};
static_assert(sizeof(MicaSidIdentifierAuthority) == 6, "MicaSidIdentifierAuthority must be 6 bytes");

struct MicaAclHeader {
    uint8_t  aclRevision;
    uint8_t  sbz1;
    uint16_t aclSize;
    uint16_t aceCount;
    uint16_t sbz2;
};
static_assert(sizeof(MicaAclHeader) == 8, "MicaAclHeader must be 8 bytes");

struct MicaAceHeader {
    uint8_t  aceType;
    uint8_t  aceFlags;
    uint16_t aceSize;
};
static_assert(sizeof(MicaAceHeader) == 4, "MicaAceHeader must be 4 bytes");

struct MicaAccessAllowedAceHeader {
    MicaAceHeader header;
    uint32_t      mask;
    uint32_t      sidStart;
};
static_assert(sizeof(MicaAccessAllowedAceHeader) == 12, "MicaAccessAllowedAceHeader must be 12 bytes");

struct MicaSecurityDescriptor64 {
    uint8_t  revision;
    uint8_t  sbz1;
    uint16_t control;
    uint32_t pad0;
    void*    owner;
    void*    group;
    void*    sacl;
    void*    dacl;
};
static_assert(sizeof(MicaSecurityDescriptor64) == 40, "MicaSecurityDescriptor64 must be 40 bytes");

} // namespace micant::abi
