#pragma once
/**
 * @file scm_diag.hpp
 * @brief Clean-Room Windows NT x64 Service Control Manager (SCM), Symbol/Stack
 *        Diagnostics (dbghelp.dll), Console & 192-Export WDK ABI (Milestone 70).
 *
 * Shared cleanly across Ring-0 ntoskrnl.exe, micadiag.sys, ntdll.dll,
 * kernel32.dll, advapi32.dll, dbghelp.dll, and MicaNT-Drivers (0-byte drift,
 * -ffreestanding -Wall -Wextra -Wpedantic -Werror).
 */

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_DIAG70_MAGIC                = 0x44473730u; // 'DG70'
inline constexpr uint32_t MICA_IOCTL_DIAG_DIAG70_WDK_AUDIT = 0x002200E0u;

// Disjoint 8-bit Handle Tags for SCM Manager & Service Handles (zero collision with existing tags)
inline constexpr uint64_t MICA_SCM_HANDLE_TAG              = 0x56000000ULL;
inline constexpr uint64_t MICA_SVC_HANDLE_TAG              = 0x58000000ULL;

// SSN 0xFE (NtScmOpMica) Operation Codes
inline constexpr uint32_t MICA_SCM_OP_OPEN_MANAGER         = 1u;
inline constexpr uint32_t MICA_SCM_OP_CLOSE_HANDLE         = 2u;
inline constexpr uint32_t MICA_SCM_OP_CREATE_SERVICE       = 3u;
inline constexpr uint32_t MICA_SCM_OP_OPEN_SERVICE         = 4u;
inline constexpr uint32_t MICA_SCM_OP_DELETE_SERVICE       = 5u;
inline constexpr uint32_t MICA_SCM_OP_START_SERVICE        = 6u;
inline constexpr uint32_t MICA_SCM_OP_CONTROL_SERVICE      = 7u;
inline constexpr uint32_t MICA_SCM_OP_QUERY_STATUS         = 8u;
inline constexpr uint32_t MICA_SCM_OP_QUERY_CONFIG         = 9u;
inline constexpr uint32_t MICA_SCM_OP_CHANGE_CONFIG        = 10u;
inline constexpr uint32_t MICA_SCM_OP_ENUM_SERVICES_EX     = 11u;
inline constexpr uint32_t MICA_SCM_OP_SET_STATUS           = 12u;

// Authentic Win32 Service States
inline constexpr uint32_t MICA_SERVICE_STOPPED             = 1u;
inline constexpr uint32_t MICA_SERVICE_START_PENDING       = 2u;
inline constexpr uint32_t MICA_SERVICE_STOP_PENDING        = 3u;
inline constexpr uint32_t MICA_SERVICE_RUNNING             = 4u;
inline constexpr uint32_t MICA_SERVICE_CONTINUE_PENDING    = 5u;
inline constexpr uint32_t MICA_SERVICE_PAUSE_PENDING       = 6u;
inline constexpr uint32_t MICA_SERVICE_PAUSED              = 7u;

// Authentic Win32 Service Control Codes
inline constexpr uint32_t MICA_SERVICE_CONTROL_STOP        = 1u;
inline constexpr uint32_t MICA_SERVICE_CONTROL_PAUSE       = 2u;
inline constexpr uint32_t MICA_SERVICE_CONTROL_CONTINUE    = 3u;
inline constexpr uint32_t MICA_SERVICE_CONTROL_INTERROGATE = 4u;
inline constexpr uint32_t MICA_SERVICE_CONTROL_SHUTDOWN    = 5u;

// Authentic Win32 Service Types & Start Types
inline constexpr uint32_t MICA_SERVICE_KERNEL_DRIVER       = 0x00000001u;
inline constexpr uint32_t MICA_SERVICE_FILE_SYSTEM_DRIVER  = 0x00000002u;
inline constexpr uint32_t MICA_SERVICE_WIN32_OWN_PROCESS   = 0x00000010u;
inline constexpr uint32_t MICA_SERVICE_WIN32_SHARE_PROCESS = 0x00000020u;
inline constexpr uint32_t MICA_SERVICE_WIN32               = 0x00000030u;
inline constexpr uint32_t MICA_SERVICE_DRIVER              = 0x0000000Bu;
inline constexpr uint32_t MICA_SERVICE_BOOT_START          = 0u;
inline constexpr uint32_t MICA_SERVICE_SYSTEM_START        = 1u;
inline constexpr uint32_t MICA_SERVICE_AUTO_START          = 2u;
inline constexpr uint32_t MICA_SERVICE_DEMAND_START        = 3u;
inline constexpr uint32_t MICA_SERVICE_DISABLED            = 4u;

inline constexpr uint32_t MICA_SERVICE_ACCEPT_STOP           = 0x00000001u;
inline constexpr uint32_t MICA_SERVICE_ACCEPT_PAUSE_CONTINUE = 0x00000002u;
inline constexpr uint32_t MICA_SERVICE_ACCEPT_SHUTDOWN       = 0x00000004u;

// Binary-Exact Win64 SERVICE_STATUS_PROCESS (36 bytes)
struct MicaServiceStatusProcess {
    uint32_t dwServiceType;
    uint32_t dwCurrentState;
    uint32_t dwControlsAccepted;
    uint32_t dwWin32ExitCode;
    uint32_t dwServiceSpecificExitCode;
    uint32_t dwCheckPoint;
    uint32_t dwWaitHint;
    uint32_t dwProcessId;
    uint32_t dwServiceFlags;
};

// Kernel-to-User SCM Service Snapshot Record (256 bytes)
struct MicaScmServiceRecord {
    MicaServiceStatusProcess status; // 36 B
    uint32_t startType;              // 40 B
    uint32_t errorControl;           // 44 B
    uint32_t flags;                  // 48 B (bit 0 = builtIn, bit 1 = deletePending)
    char     serviceName[48];        // 96 B
    char     displayName[64];        // 160 B
    char     binaryPath[96];         // 256 B
};

// Unified SMAP-Hardened SSN 0xFE (NtScmOpMica) Request Packet (320 bytes)
struct MicaScmOpReq {
    uint32_t op;                     // MICA_SCM_OP_*
    uint32_t param0;                 // desiredAccess / controlCode / serviceTypeFilter
    uint32_t param1;                 // serviceType / serviceStateFilter
    uint32_t param2;                 // startType
    uint32_t param3;                 // errorControl
    uint32_t outWin32Error;          // 0 = ERROR_SUCCESS
    uint64_t handle;                 // input SCM or Service handle
    uint64_t outHandle;              // output SCM or Service handle
    uint64_t userBufVa;              // optional user buffer for ENUM_SERVICES
    uint32_t userBufBytes;           // user buffer capacity
    uint32_t outCount;               // count returned / required
    MicaServiceStatusProcess status; // in/out status (36 B)
    uint32_t pad0;                   // align to 8
    char     serviceName[48];
    char     displayName[64];
    char     binaryPath[96];
    uint32_t reserved[4];
};

// Authentic WDK KBUGCHECK_CALLBACK_RECORD (64 bytes, 192-Export WDK)
using MicaBugCheckCallbackFn = void (*)(void* buffer, uint32_t length) noexcept;

struct MicaBugCheckCallbackRecord {
    uint32_t               magic;       // 0x42434342 ('BCCB') when registered
    uint32_t               state;       // 0 = Unassigned, 1 = Inserted
    MicaBugCheckCallbackFn callbackRoutine;
    void*                  buffer;
    uint32_t               length;
    uint32_t               pad0;
    const char*            component;
    uint64_t               checksum;
    uint64_t               reserved[2];
};

// SSN 0xFF: NtQueryDiag70Telemetry Snapshot (96 bytes)
struct MicaDiag70Telemetry {
    uint32_t magic;                     // MICA_DIAG70_MAGIC ('DG70')
    uint32_t scmHandlesOpened;
    uint32_t scmHandlesActive;
    uint32_t svcHandlesOpened;
    uint32_t svcHandlesActive;
    uint32_t servicesCreated;
    uint32_t servicesDeleted;
    uint32_t servicesActive;
    uint32_t serviceStarts;
    uint32_t serviceControls;
    uint32_t serviceEnums;
    uint32_t handlesAutoReclaimed;
    uint32_t bugCheckCallbacksRegistered;
    uint32_t bugCheckCallbacksActive;
    uint32_t wdkDiagCalls;
    uint32_t wdkExportCount;            // 192
    uint32_t reserved[8];
};

// IOCTL 0x002200E0: Milestone 70 192-Export WDK Audit Reply (micadiag.sys, 188 IAT imports) (64 bytes)
struct MicaDiag70WdkAuditReply {
    uint32_t magic;                     // MICA_DIAG70_MAGIC ('DG70')
    uint32_t exportsTested;             // 6
    uint32_t bugCheckRegOk;             // 1 (KeRegisterBugCheckCallback)
    uint32_t bugCheckDeregOk;           // 1 (KeDeregisterBugCheckCallback)
    uint32_t stackFramesCaptured;       // >= 1 (RtlCaptureStackBackTrace)
    uint32_t stackBackTraceHash;        // non-zero hash
    uint32_t zwSysBasicCpus;            // 4 (ZwQuerySystemInformation(0))
    uint32_t prevModeOk;                // 1 (ExGetPreviousMode <= 1)
    uint32_t validAddrOk;               // 1 (MmIsAddressValid(valid)==1 && MmIsAddressValid(null)==0)
    uint32_t wdkTotalExports;           // 192
    uint64_t firstCapturedRip;          // high-half kernel/driver return RIP
    uint32_t reserved[4];
};

static_assert(sizeof(MicaServiceStatusProcess) == 36, "MicaServiceStatusProcess ABI mismatch");
static_assert(sizeof(MicaScmServiceRecord) == 256, "MicaScmServiceRecord ABI mismatch");
static_assert(sizeof(MicaScmOpReq) == 320, "MicaScmOpReq ABI mismatch");
static_assert(sizeof(MicaBugCheckCallbackRecord) == 64, "MicaBugCheckCallbackRecord ABI mismatch");
static_assert(sizeof(MicaDiag70Telemetry) == 96, "MicaDiag70Telemetry ABI mismatch");
static_assert(sizeof(MicaDiag70WdkAuditReply) == 64, "MicaDiag70WdkAuditReply ABI mismatch");

} // namespace micant::abi
