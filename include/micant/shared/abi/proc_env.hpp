#pragma once
/**
 * @file proc_env.hpp
 * @brief Clean-Room Windows NT x64 Process Environment Block, CWD Inheritance,
 *        CREATE_SUSPENDED Primary Thread Control & Landmark 200-Export WDK ABI
 *        (Milestone 71).
 *
 * Shared cleanly across Ring-0 ntoskrnl.exe, micadiag.sys, ntdll.dll,
 * kernel32.dll, advapi32.dll, userenv.dll, shlwapi.dll, and MicaNT-Drivers
 * (0-byte drift, -ffreestanding -Wall -Wextra -Wpedantic -Werror).
 */

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_PROC_ENV71_MAGIC                = 0x50453731u; // 'PE71'
inline constexpr uint32_t MICA_IOCTL_DIAG_PROCENV71_WDK_AUDIT  = 0x002200E4u;

// Canonical PEB Extended Offsets inside 32 KiB PROC_VA_TEB_BASE (zero collision with existing slots)
//   +0x0C00..+0x0DFF ( 512 B): Inherited/custom Current Working Directory (UTF-16LE, NUL-terminated)
//   +0x2800..+0x37FF (4096 B): Extended Process Environment Block (double-NUL UTF-16LE)
inline constexpr uint32_t MICA_PEB_CWD_OFFSET                  = 0x0C00u;
inline constexpr uint32_t MICA_PEB_CWD_BYTES                   = 512u;
inline constexpr uint32_t MICA_PEB_ENV_EXT_OFFSET              = 0x2800u;
inline constexpr uint32_t MICA_PEB_ENV_EXT_BYTES               = 4096u;

// Flag bit in MicaStartupStdio::flags indicating MicaStartupExt follows immediately
inline constexpr uint32_t MICA_STARTF_HAS_EXT71                = 0x00080000u;

// Authentic Win32 CreateProcess Creation Flags
inline constexpr uint32_t MICA_PROC_CREATE_SUSPENDED           = 0x00000004u;
inline constexpr uint32_t MICA_CREATE_NEW_CONSOLE              = 0x00000010u;
inline constexpr uint32_t MICA_CREATE_UNICODE_ENVIRONMENT      = 0x00000400u;

// Authentic Windows NT RtlHashUnicodeString Algorithms
inline constexpr uint32_t MICA_HASH_STRING_ALGORITHM_DEFAULT   = 0u;
inline constexpr uint32_t MICA_HASH_STRING_ALGORITHM_X65599    = 1u;

// Extended NtCreateUserProcess (SSN 0x58) Startup Payload (200 bytes)
// First 40 bytes match binary-exact MicaStartupStdio so legacy callers remain 100% compatible.
struct MicaStartupExt {
    uint32_t flags{0};                 // +0x00: MICA_STARTF_* | MICA_STARTF_HAS_EXT71
    uint32_t reserved0{0};             // +0x04
    uint64_t hStdInput{0};             // +0x08
    uint64_t hStdOutput{0};            // +0x10
    uint64_t hStdError{0};             // +0x18
    uint64_t hPrimaryToken{0};         // +0x20
    uint32_t extMagic{0};              // +0x28: MICA_PROC_ENV71_MAGIC ('PE71')
    uint32_t creationFlags{0};         // +0x2C: CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | ...
    uint64_t envBlockVa{0};            // +0x30: optional double-NUL environment block in caller VA
    uint32_t envBlockBytes{0};         // +0x38: byte length of envBlockVa (capped to 4096 B)
    uint32_t envIsAnsi{0};             // +0x3C: 0 = UTF-16LE, 1 = ANSI double-NUL
    char     currentDir[128]{};        // +0x40: optional NUL-terminated ASCII CWD
    uint32_t reserved[2]{};            // +0xC0: pad to 200 B
};

// SSN 0x100: NtQueryProcEnv71Telemetry Snapshot (96 bytes)
struct MicaProcEnv71Telemetry {
    uint32_t magic;                     // MICA_PROC_ENV71_MAGIC ('PE71')
    uint32_t processesCreatedWithExt;
    uint32_t envBlocksPropagated;
    uint32_t cwdOverridesApplied;
    uint32_t suspendedProcessesCreated;
    uint32_t primaryThreadsSuspended;
    uint32_t primaryThreadsResumed;
    uint32_t activeSuspendedProcesses;
    uint32_t wdkProcEnvCalls;
    uint32_t wdkExportCount;            // 200
    uint32_t ntGlobalFlags;
    uint32_t reserved[13];
};

// IOCTL 0x002200E4: Milestone 71 Landmark 200-Export WDK Audit Reply (micadiag.sys, 196 IAT imports) (64 bytes)
struct MicaProcEnv71WdkAuditReply {
    uint32_t magic;                     // MICA_PROC_ENV71_MAGIC ('PE71')
    uint32_t exportsTested;             // 8
    uint32_t curProcNonNull;            // 1 (PsGetCurrentProcess != nullptr)
    uint32_t callerPid;                 // PsGetCurrentProcessId()
    uint32_t exitStatusPending;         // 1 (PsGetProcessExitStatus(curProc) == 0x103)
    uint32_t isSystemThreadVal;         // 0 for Ring-3 caller thread (PsIsSystemThread)
    uint32_t ntGlobalFlags;             // RtlGetNtGlobalFlags()
    uint32_t appendUniToStrOk;          // 1 (RtlAppendUnicodeToString + overflow guard)
    uint32_t appendUniStrToStrOk;       // 1 (RtlAppendUnicodeStringToString + overflow guard)
    uint32_t hashCaseInsensitiveEq;     // 1 (RtlHashUnicodeString X65599 case-insensitive & case-sensitive)
    uint32_t hashValue;                 // non-zero X65599 hash
    uint32_t wdkTotalExports;           // 200
    uint32_t reserved[4];
};

static_assert(offsetof(MicaStartupExt, extMagic) == 40, "MicaStartupExt 40-byte stdio prefix ABI mismatch");
static_assert(sizeof(MicaStartupExt) == 200, "MicaStartupExt ABI mismatch");
static_assert(sizeof(MicaProcEnv71Telemetry) == 96, "MicaProcEnv71Telemetry ABI mismatch");
static_assert(sizeof(MicaProcEnv71WdkAuditReply) == 64, "MicaProcEnv71WdkAuditReply ABI mismatch");

} // namespace micant::abi
