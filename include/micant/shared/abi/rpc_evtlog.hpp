#pragma once
/**
 * @file rpc_evtlog.hpp
 * @brief Clean-Room Windows NT x64 Local RPC (rpcrt4.dll over Kernel ALPC),
 *        Ring-0 Event Log Service (advapi32.dll + wevtapi.dll) & 208-Export
 *        WDK ABI (Milestone 72).
 *
 * 100% self-contained (<cstdint> & <cstddef> only) for zero-drift sharing across
 * Ring-0 ntoskrnl.exe, micadiag.sys, ntdll.dll, kernel32.dll, advapi32.dll,
 * rpcrt4.dll, wevtapi.dll, and standalone MicaNT-Drivers (-ffreestanding -Wall
 * -Wextra -Wpedantic -Werror).
 */

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_RPC_EVT72_MAGIC                 = 0x52453732u; // 'RE72'
inline constexpr uint32_t MICA_IOCTL_DIAG_RPCEVT72_WDK_AUDIT   = 0x002200E8u;

// Disjoint 8-bit Handle Tag for Ring-0 Event Log Handles (zero collision across all NT tags)
inline constexpr uint64_t MICA_EVTLOG_HANDLE_TAG               = 0x5A000000ULL;

// SSN 0x101 (NtEventLogOpMica) Operation Codes
inline constexpr uint32_t MICA_EVTLOG_OP_OPEN_LOG              = 1u;
inline constexpr uint32_t MICA_EVTLOG_OP_REGISTER_SOURCE       = 2u;
inline constexpr uint32_t MICA_EVTLOG_OP_CLOSE_HANDLE          = 3u;
inline constexpr uint32_t MICA_EVTLOG_OP_REPORT_EVENT          = 4u;
inline constexpr uint32_t MICA_EVTLOG_OP_READ_EVENT            = 5u;
inline constexpr uint32_t MICA_EVTLOG_OP_QUERY_INFO            = 6u;
inline constexpr uint32_t MICA_EVTLOG_OP_CLEAR_LOG             = 7u;
inline constexpr uint32_t MICA_EVTLOG_OP_ENUM_CHANNELS         = 8u;
inline constexpr uint32_t MICA_EVTLOG_OP_UUID_CREATE           = 9u;

// Authentic Win32 Event Types
inline constexpr uint16_t MICA_EVENTLOG_SUCCESS                = 0x0000u;
inline constexpr uint16_t MICA_EVENTLOG_ERROR_TYPE             = 0x0001u;
inline constexpr uint16_t MICA_EVENTLOG_WARNING_TYPE           = 0x0002u;
inline constexpr uint16_t MICA_EVENTLOG_INFORMATION_TYPE       = 0x0004u;
inline constexpr uint16_t MICA_EVENTLOG_AUDIT_SUCCESS          = 0x0008u;
inline constexpr uint16_t MICA_EVENTLOG_AUDIT_FAILURE          = 0x0010u;

// Authentic Win32 ReadEventLog Flags
inline constexpr uint32_t MICA_EVENTLOG_SEQUENTIAL_READ        = 0x0001u;
inline constexpr uint32_t MICA_EVENTLOG_SEEK_READ              = 0x0002u;
inline constexpr uint32_t MICA_EVENTLOG_FORWARDS_READ          = 0x0004u;
inline constexpr uint32_t MICA_EVENTLOG_BACKWARDS_READ         = 0x0008u;

// Authentic Win32 EVENTLOGRECORD Reserved Magic ('LfLe')
inline constexpr uint32_t MICA_EVENTLOG_RECORD_MAGIC           = 0x654C664Cu;

// Binary-Exact 16-Byte GUID / UUID (shared across WDK ExUuidCreate, RtlStringFromGUID & rpcrt4.dll)
struct MicaDdkGuid {
    uint32_t data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t  data4[8];
};

// Authentic WDK IO_ERROR_LOG_PACKET Core Layout (64 bytes, 208-Export WDK)
// IoAllocateErrorLogEntry prepends a 16-byte hidden pool header before this packet!
struct MicaIoErrorLogPacket {
    uint8_t  majorFunctionCode;
    uint8_t  retryCount;
    uint16_t dumpDataSize;
    uint16_t numberOfStrings;
    uint16_t stringOffset;
    uint16_t eventCategory;
    uint16_t pad0;
    uint32_t errorCode;
    uint32_t uniqueErrorValue;
    int32_t  finalStatus;
    uint32_t sequenceNumber;
    uint32_t ioControlCode;
    uint64_t deviceOffset;
    uint32_t dumpData[6];
};

// Kernel-to-User Structured Event Log Record Snapshot (320 bytes)
struct MicaEventLogRecord {
    uint32_t recordNumber;
    uint32_t timeGenerated;      // UNIX epoch seconds
    uint32_t timeWritten;        // UNIX epoch seconds
    uint32_t eventId;
    uint16_t eventType;          // MICA_EVENTLOG_*
    uint16_t eventCategory;
    uint16_t numStrings;
    uint16_t rawDataLen;         // <= 32
    uint32_t channelId;          // 0=System, 1=Application, 2=Security, 3=Setup
    uint32_t callerPid;
    uint32_t flags;              // bit 0 = kernelDriverErrorLog
    uint32_t reserved0;
    char     sourceName[32];
    char     computerName[24];
    char     channelName[24];
    char     message[168];       // NUL-separated strings (or primary message)
    uint8_t  rawData[32];
};

// Unified SMAP-Hardened SSN 0x101 (NtEventLogOpMica) Request Packet (256 bytes)
struct MicaEventLogOpReq {
    uint32_t op;                 // MICA_EVTLOG_OP_*
    uint32_t param0;             // readFlags / sequentialFlag / eventIdFilter
    uint32_t param1;             // recordOffset / channelIndex
    uint32_t param2;             // maxRecords / reserved
    uint32_t outWin32Error;      // 0 = ERROR_SUCCESS
    uint32_t outCount;           // record count / records read / channel count
    uint32_t outOldest;          // oldest record number
    uint32_t outFlags;           // auxiliary flags
    uint64_t handle;             // input EventLog handle
    uint64_t outHandle;          // output EventLog handle
    uint64_t userBufVa;          // optional user pointer (MicaEventLogRecord* or MicaDdkGuid* or char[48]*)
    uint32_t userBufBytes;       // capacity of userBufVa
    uint32_t pad0;
    char     channelName[48];
    char     sourceName[48];
    uint32_t reserved[24];
};

// Local RPC Wire Frame transmitted over Kernel ALPC (\RPC Control\<endpoint>) (<= 512 B ALPC payload)
inline constexpr uint32_t MICA_RPC_WIRE_MAGIC                  = 0x52504332u; // 'RPC2'
inline constexpr uint32_t MICA_RPC_WIRE_MAX_DATA               = 448u;

struct MicaRpcWireMessage {
    uint32_t    magic;           // MICA_RPC_WIRE_MAGIC
    uint32_t    procNum;         // RPC procedure number
    uint32_t    rpcStatus;       // RPC_S_OK (0) on reply
    uint32_t    dataLen;         // <= MICA_RPC_WIRE_MAX_DATA
    MicaDdkGuid interfaceUuid;   // Target RPC interface UUID (16 B)
    uint32_t    serverPid;       // Populated by server / kernel
    uint32_t    serverCpu;       // Hardware CPU core that executed dispatch
    uint32_t    clientPid;       // Kernel-stamped unforgeable caller PID
    uint32_t    flags;
    uint8_t     data[MICA_RPC_WIRE_MAX_DATA];
};

// SSN 0x102: NtQueryRpcEvt72Telemetry Snapshot (96 bytes)
struct MicaRpcEvt72Telemetry {
    uint32_t magic;                  // MICA_RPC_EVT72_MAGIC ('RE72')
    uint32_t evtHandlesOpened;
    uint32_t evtHandlesActive;
    uint32_t evtRecordsWritten;
    uint32_t evtRecordsRead;
    uint32_t evtChannelsCleared;
    uint32_t evtHandlesAutoReclaimed;
    uint32_t kernelErrorLogEntries;
    uint32_t exUuidCreated;
    uint32_t alpcRpcApCalls;
    uint32_t wdkRpcEvtCalls;
    uint32_t wdkExportCount;         // 208
    uint32_t reserved[12];
};

// IOCTL 0x002200E8: Milestone 72 208-Export WDK Audit Reply (micadiag.sys, 204 IAT imports) (64 bytes)
struct MicaRpcEvt72WdkAuditReply {
    uint32_t magic;                  // MICA_RPC_EVT72_MAGIC ('RE72')
    uint32_t exportsTested;          // 8
    uint32_t errLogWrittenOk;        // 1 (IoAllocateErrorLogEntry + IoWriteErrorLogEntry -> System log)
    uint32_t errLogFreedOk;          // 1 (IoAllocateErrorLogEntry + IoFreeErrorLogEntry 0-leak)
    uint32_t exUuidOk;               // 1 (ExUuidCreate two distinct RFC 4122 v4 UUIDs)
    uint32_t uuidVersion;            // 4
    uint32_t guidRoundTripOk;        // 1 (RtlStringFromGUID + RtlGUIDFromString + RtlFreeUnicodeString)
    uint32_t rtlCmpMemPartial;       // 5 (partial mismatch index)
    uint32_t rtlCmpMemFull;          // 16 (full match length)
    uint32_t wdkTotalExports;        // 208
    uint32_t reserved[6];
};

static_assert(sizeof(MicaDdkGuid) == 16, "MicaDdkGuid ABI mismatch");
static_assert(sizeof(MicaIoErrorLogPacket) == 64, "MicaIoErrorLogPacket ABI mismatch");
static_assert(sizeof(MicaEventLogRecord) == 320, "MicaEventLogRecord ABI mismatch");
static_assert(sizeof(MicaEventLogOpReq) == 256, "MicaEventLogOpReq ABI mismatch");
static_assert(sizeof(MicaRpcWireMessage) == 496, "MicaRpcWireMessage ABI mismatch");
static_assert(sizeof(MicaRpcEvt72Telemetry) == 96, "MicaRpcEvt72Telemetry ABI mismatch");
static_assert(sizeof(MicaRpcEvt72WdkAuditReply) == 64, "MicaRpcEvt72WdkAuditReply ABI mismatch");

} // namespace micant::abi
