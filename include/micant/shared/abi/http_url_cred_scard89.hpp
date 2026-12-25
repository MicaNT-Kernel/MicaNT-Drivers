#pragma once
// ============================================================================
// MicaNT: Canonical Freestanding Windows NT HTTP Server API (httpapi.dll 67th),
//         URL Monikers & MIME Engine (urlmon.dll 68th),
//         Credential UI Parsing & Packing (credui.dll 69th),
//         PC/SC Smart Card Resource Manager (winscard.dll 70th — Landmark 70!),
//         & Landmark 344-Export WDK ByteSwap / 1980-Time / BitOp ABI
//         (Milestone 89)
// (include/micant/shared/abi/http_url_cred_scard89.hpp)
//
// Self-contained ISO C++23: ONLY <cstdint> and <cstddef>. Zero host STL.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M89_MAGIC                  = 0x4D383930u; // 'M890'
inline constexpr uint32_t MICA_IOCTL_DIAG_M89_WDK_AUDIT   = 0x0022012Cu;

// Disjoint Ring-0 Per-PID Handle Tags (4-point exit/crash auto-reclaimed!)
inline constexpr uint64_t MICA_HTTPAPI_HANDLE_TAG         = 0x9E000000ULL; // Bit 22..23: 0=Session, 0x40=UrlGroup, 0x80=ReqQueue
inline constexpr uint64_t MICA_SCARD_CTX_HANDLE_TAG       = 0xA0000000ULL;
inline constexpr uint64_t MICA_SCARD_CARD_HANDLE_TAG      = 0xA2000000ULL;

// Syscall 0x122 (NtHttpUrlCredScardOpMica) Operations
inline constexpr uint32_t MICA_M89_OP_HTTP_INIT           = 1u;
inline constexpr uint32_t MICA_M89_OP_HTTP_TERM           = 2u;
inline constexpr uint32_t MICA_M89_OP_HTTP_CREATE_SESS    = 3u;
inline constexpr uint32_t MICA_M89_OP_HTTP_CLOSE_SESS     = 4u;
inline constexpr uint32_t MICA_M89_OP_HTTP_CREATE_UG      = 5u;
inline constexpr uint32_t MICA_M89_OP_HTTP_CLOSE_UG       = 6u;
inline constexpr uint32_t MICA_M89_OP_HTTP_ADD_URL        = 7u;
inline constexpr uint32_t MICA_M89_OP_HTTP_REM_URL        = 8u;
inline constexpr uint32_t MICA_M89_OP_HTTP_CREATE_QUEUE   = 9u;
inline constexpr uint32_t MICA_M89_OP_HTTP_CLOSE_QUEUE    = 10u;

inline constexpr uint32_t MICA_M89_OP_URLMON_SET_OPT      = 16u;
inline constexpr uint32_t MICA_M89_OP_URLMON_GET_OPT      = 17u;
inline constexpr uint32_t MICA_M89_OP_URLMON_NOTE_SNIFF   = 18u;

inline constexpr uint32_t MICA_M89_OP_CREDUI_NOTE_OP      = 32u;

inline constexpr uint32_t MICA_M89_OP_SCARD_ESTABLISH     = 48u;
inline constexpr uint32_t MICA_M89_OP_SCARD_RELEASE       = 49u;
inline constexpr uint32_t MICA_M89_OP_SCARD_IS_VALID      = 50u;
inline constexpr uint32_t MICA_M89_OP_SCARD_LIST_READERS  = 51u;
inline constexpr uint32_t MICA_M89_OP_SCARD_CONNECT       = 52u;
inline constexpr uint32_t MICA_M89_OP_SCARD_DISCONNECT    = 53u;
inline constexpr uint32_t MICA_M89_OP_SCARD_TRANSMIT      = 54u;
inline constexpr uint32_t MICA_M89_OP_SCARD_GET_STATUS    = 55u;

#pragma pack(push, 1)

struct MicaHttpUrlCredScardOpReq {
    uint32_t op;            // MICA_M89_OP_*
    uint32_t flags;         // HTTP / SCARD / URLMON flags
    uint64_t handle;        // Primary handle (Session / UrlGroup / ReqQueue / SCARDCONTEXT / SCARDHANDLE)
    uint64_t handle2;       // Secondary handle (parent Session / created UrlGroup / SCARDHANDLE)
    uint32_t param1;        // majorVer / scope / shareMode / optionId
    uint32_t param2;        // minorVer / prefProto / activeProto / readerState
    uint32_t param3;        // urlCount / disposition / atrLen
    uint32_t status;        // Win32 / SCARD error (0 = ERROR_SUCCESS)
    uint64_t inBufVa;       // Optional user input VA (APDU send buffer / session opt value)
    uint32_t inBufBytes;
    uint32_t outBufBytes;
    uint64_t outBufVa;      // Optional user output VA (APDU recv / ATR / readers / session opt)
    uint32_t outLen;
    uint32_t reserved0;
    char     textA[104];    // URL prefix / queue name / reader name / user-agent
    char     textB[80];     // Extra string
};
static_assert(sizeof(MicaHttpUrlCredScardOpReq) == 256, "MicaHttpUrlCredScardOpReq must be 256 bytes");

struct MicaM89Telemetry {
    uint32_t magic;                  // MICA_M89_MAGIC ('M890')
    uint32_t httpSessionsOpened;
    uint32_t httpSessionsActive;
    uint32_t httpUrlGroupsOpened;
    uint32_t httpUrlGroupsActive;
    uint32_t httpReqQueuesOpened;
    uint32_t httpReqQueuesActive;
    uint32_t httpHandlesReclaimed;
    uint32_t httpUrlsRegistered;
    uint32_t urlmonMimeSniffs;
    uint32_t urlmonOptUpdates;
    uint32_t creduiOpsTotal;
    uint32_t scardCtxsOpened;
    uint32_t scardCtxsActive;
    uint32_t scardCtxsReclaimed;
    uint32_t scardCardsOpened;
    uint32_t scardCardsActive;
    uint32_t scardCardsReclaimed;
    uint32_t scardApdusTransmitted;
    uint32_t apOpsTotal;
    uint32_t wdkSwapTimeBitCalls;
    uint32_t wdkExportCount;         // 344
    uint32_t knownDllCount;          // 70
    uint32_t apiSetCount;            // 85
};
static_assert(sizeof(MicaM89Telemetry) == 96, "MicaM89Telemetry must be 96 bytes");

struct MicaM89WdkAuditReply {
    uint32_t magic;                  // MICA_M89_MAGIC ('M890')
    uint32_t wdkExportCount;         // 344
    uint32_t byteSwap16_64Ok;        // RtlUshortByteSwap + RtlUlonglongByteSwap
    uint32_t time1980EpochOk;        // 1980-01-01 == 119600064000000000 & pre-1980 rejected
    uint32_t time1980RoundtripOk;    // RtlSecondsSince1980ToTime <-> RtlTimeToSecondsSince1980
    uint32_t bitSetTestClearOk;      // RtlSetBit + RtlTestBit + RtlClearBit + OOB safety
    uint32_t forwardRunClearOk;      // RtlFindNextForwardRunClear multi-run scan
    uint32_t run1Start;
    uint32_t run1Len;
    uint32_t run2Start;
    uint32_t run2Len;
    uint32_t wdkCallsTotal;
    uint32_t reserved[4];
};
static_assert(sizeof(MicaM89WdkAuditReply) == 64, "MicaM89WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
