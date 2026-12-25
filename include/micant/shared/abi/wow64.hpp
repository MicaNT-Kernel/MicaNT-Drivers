#pragma once
/**
 * @file wow64.hpp
 * @brief Clean-Room Windows NT x64 Hardware WoW64 (32-Bit x86 Compatibility Mode)
 *        ABI Contracts (Milestone 65).
 *
 * Shared cleanly across:
 *   - Ring-0 ntoskrnl.exe (PE32 loader, private <4 GiB uPml4[0], FS base, FS redirector)
 *   - Ring-3 64-bit wow64cpu.dll (CS=0x23 <-> CS=0x33 Heaven's Gate CPU bridge)
 *   - Ring-3 32-bit C:\Windows\SysWOW64\ (ntdll.dll, kernel32.dll, ucrtbase.dll)
 *   - Ring-3 64-bit ntdll.dll / kernel32.dll (IsWow64Process / IsWow64Process2 / Telemetry)
 *
 * Architecture-neutral ISO C++23: compiles identically on x86_64 and i686 with
 * zero pointer-width drift (-ffreestanding -Wall -Wextra -Wpedantic -Werror).
 */

#include <cstdint>
#include <cstddef>

namespace micant::abi {

// ============================================================================
// 1. Canonical Windows NT Machine & Process Information Class Constants
// ============================================================================
inline constexpr uint16_t MICA_IMAGE_FILE_MACHINE_UNKNOWN = 0x0000u;
inline constexpr uint16_t MICA_IMAGE_FILE_MACHINE_I386    = 0x014Cu;
inline constexpr uint16_t MICA_IMAGE_FILE_MACHINE_AMD64   = 0x8664u;

inline constexpr uint32_t MICA_PROCESS_WOW64_INFORMATION  = 26u; // NtQueryInformationProcess Class 26

// ============================================================================
// 2. Canonical WoW64 <4 GiB Per-Process Virtual Address Map (Private uPml4[0])
// ============================================================================
inline constexpr uint32_t WOW64_EXE_BASE        = 0x00400000u; // Default 32-bit PE32 EXE image base (up to 4 MiB)
inline constexpr uint32_t WOW64_EXE_MAX_SIZE    = 0x00400000u; // 4 MiB max PE32 EXE image
inline constexpr uint32_t WOW64_HEAP_BASE       = 0x10000000u; // Dynamic <4 GiB VirtualAlloc / Heap arena start
inline constexpr uint32_t WOW64_HEAP_LIMIT      = 0x60000000u; // 1.25 GiB dynamic 32-bit VM arena limit
inline constexpr uint32_t WOW64_DLL_BASE        = 0x70000000u; // 32-bit C:\Windows\SysWOW64\ DLL arena (64 MiB)
inline constexpr uint32_t WOW64_DLL_SIZE        = 0x04000000u;
inline constexpr uint32_t WOW64_CPU_BASE        = 0x78000000u; // 64-bit PE32+ wow64cpu.dll mapped <4 GiB for Heaven's Gate
inline constexpr uint32_t WOW64_CPU_MAX_SIZE    = 0x00100000u; // 1 MiB reserved for wow64cpu.dll
inline constexpr uint32_t WOW64_GATE_STUB_VA    = 0x78FE0000u; // 4 KiB RX page: X86SwitchTo64BitMode (ljmp 0x33:Wow64CpuEntry64)
inline constexpr uint32_t WOW64_TEB32_VA        = 0x7EF00000u; // 32-bit TEB32 (8 KiB, pointed to by IA32_FS_BASE)
inline constexpr uint32_t WOW64_PEB32_VA        = 0x7EF02000u; // 32-bit PEB32 (64 KiB)
inline constexpr uint32_t WOW64_TEB_PEB_SIZE    = 0x00012000u; // 72 KiB total (8 KiB TEB32 + 64 KiB PEB32)
inline constexpr uint32_t WOW64_STACK_BASE      = 0x7F000000u; // 32-bit Ring-3 stack bottom
inline constexpr uint32_t WOW64_STACK_SIZE      = 0x00010000u; // 64 KiB 32-bit stack
inline constexpr uint32_t WOW64_STACK_TOP       = 0x7F00FFF0u; // Initial 16-byte aligned 32-bit ESP

// 64-bit PML4[1] bounce scratch region inside a WoW64 process (used by wow64cpu.dll for SMAP-safe 64-bit syscalls)
inline constexpr uint64_t WOW64_BOUNCE64_VA     = 0x0000008000400000ULL;
inline constexpr uint64_t WOW64_BOUNCE64_SIZE   = 0x0000000000010000ULL; // 64 KiB

// Canonical Windows x86 TEB32 & PEB32 Offsets
inline constexpr uint32_t TEB32_EXCEPTION_LIST_OFF = 0x0000u;
inline constexpr uint32_t TEB32_STACK_BASE_OFF     = 0x0004u;
inline constexpr uint32_t TEB32_STACK_LIMIT_OFF    = 0x0008u;
inline constexpr uint32_t TEB32_SELF_OFF           = 0x0018u;
inline constexpr uint32_t TEB32_PID_OFF            = 0x0020u;
inline constexpr uint32_t TEB32_TID_OFF            = 0x0024u;
inline constexpr uint32_t TEB32_TLS_PTR_OFF        = 0x002Cu;
inline constexpr uint32_t TEB32_PEB_OFF            = 0x0030u;
inline constexpr uint32_t TEB32_LAST_ERROR_OFF     = 0x0034u;
inline constexpr uint32_t TEB32_ERRNO_OFF          = 0x0070u;
inline constexpr uint32_t TEB32_WOW32RESERVED_OFF  = 0x00C0u; // Pointer to X86SwitchTo64BitMode (0x78FE0000)
inline constexpr uint32_t TEB32_TLS_SLOTS_OFF      = 0x0E10u; // 64 x uint32_t TLS slots

inline constexpr uint32_t PEB32_BEING_DEBUGGED_OFF = 0x0002u;
inline constexpr uint32_t PEB32_IMAGE_BASE_OFF     = 0x0008u;
inline constexpr uint32_t PEB32_PROCESS_HEAP_OFF   = 0x0018u;
inline constexpr uint32_t PEB32_APISET_MAP_OFF     = 0x0038u; // Pointer to binary API-Set Schema v6 table (PEB32+0x4000)
inline constexpr uint32_t PEB32_STD_IN_OFF         = 0x0090u;
inline constexpr uint32_t PEB32_STD_OUT_OFF        = 0x0094u;
inline constexpr uint32_t PEB32_STD_ERR_OFF        = 0x0098u;
inline constexpr uint32_t PEB32_CMDLINE_OFF        = 0x1000u; // UTF-16LE command line
inline constexpr uint32_t PEB32_ENV_OFF            = 0x1600u; // UTF-16LE environment block
inline constexpr uint32_t PEB32_LDR_TABLE_OFF      = 0x1800u; // MicaPeb32LdrTable
inline constexpr uint32_t PEB32_TLS_ARRAY_OFF      = 0x3800u; // Static TLS pointer array
inline constexpr uint32_t PEB32_TLS_DATA_OFF       = 0x3880u; // Static TLS raw data
inline constexpr uint32_t PEB32_APISET_TABLE_OFF   = 0x4000u; // Binary API-Set v6 table (48 KiB: 0x4000..0xFFFF)

inline constexpr uint32_t WOW64_PEB32_LDR_MAGIC    = 0x3233444Cu; // 'LD32'
inline constexpr uint32_t WOW64_PEB32_LDR_MAX_MODS = 32u;

// ============================================================================
// 3. 32-Bit PEB32 Loader Table
// ============================================================================
struct MicaPeb32LdrEntry {
    uint32_t imageBase;
    uint32_t sizeOfImage;
    uint32_t entryPointVa;
    uint32_t flags;
    char     name[32];
};

struct MicaPeb32LdrTable {
    uint32_t          magic;          // WOW64_PEB32_LDR_MAGIC
    uint32_t          count;
    uint32_t          tlsCallbacksVa; // PE32 static TLS callbacks array VA (<4 GiB)
    uint32_t          reserved;
    MicaPeb32LdrEntry entries[WOW64_PEB32_LDR_MAX_MODS];
};

// ============================================================================
// 4. Heaven's Gate CS=0x23 <-> CS=0x33 Thunk Call Frame (64 B, Fixed Width)
// ============================================================================
enum MicaWow64Op : uint32_t {
    WOW64_OP_NOP                 = 0u,
    WOW64_OP_TERMINATE_PROCESS   = 1u,  // arg0=exitCode
    WOW64_OP_WRITE_FILE          = 2u,  // arg0=handle, arg1=buf32, arg2=len, arg3=outWritten32
    WOW64_OP_READ_FILE           = 3u,  // arg0=handle, arg1=buf32, arg2=len, arg3=outRead32
    WOW64_OP_CREATE_FILE_W       = 4u,  // arg0=pathW32, arg1=access, arg2=disposition, arg3=flags -> result=handle
    WOW64_OP_CLOSE_HANDLE        = 5u,  // arg0=handle
    WOW64_OP_DELETE_FILE_W       = 6u,  // arg0=pathW32
    WOW64_OP_SET_FILE_POINTER    = 7u,  // arg0=handle, arg1=distLo, arg2=moveMethod -> result=newPos
    WOW64_OP_FLUSH_FILE          = 8u,  // arg0=handle
    WOW64_OP_VIRTUAL_ALLOC       = 9u,  // arg0=addr32, arg1=size, arg2=allocType, arg3=protect -> result=va32
    WOW64_OP_VIRTUAL_FREE        = 10u, // arg0=addr32, arg1=size, arg2=freeType -> result=bool
    WOW64_OP_VIRTUAL_PROTECT     = 11u, // arg0=addr32, arg1=size, arg2=newProt, arg3=outOldProt32 -> result=bool
    WOW64_OP_VIRTUAL_QUERY       = 12u, // arg0=addr32, arg1=outMbi32 (28B) -> result=bytes
    WOW64_OP_SLEEP_EX            = 13u, // arg0=ms, arg1=alertable
    WOW64_OP_QPC                 = 14u, // arg0=outCounter64_32, arg1=outFreq64_32
    WOW64_OP_LOAD_LIBRARY_W      = 15u, // arg0=nameW32 -> result=base32
    WOW64_OP_FS_REDIR_CTRL       = 16u, // arg0=action(0=query,1=disable,2=revert), arg1=oldState -> result=prevState
    WOW64_OP_IS_WOW64_PROC       = 17u, // arg0=hProcess -> result=peb32Va
    WOW64_OP_DEVICE_IO_CONTROL   = 18u, // arg0=devNameA32, arg1=ioctl, arg2=in32, arg3=inLen, arg4=out32, arg5=outLen -> result=bytesRet (or ~0 on fail)
    WOW64_OP_RESOLVE_APISET      = 19u, // arg0=nameA32, arg1=outHostA32, arg2=cap -> result=bool
    WOW64_OP_CREATE_EVENT_W      = 20u, // arg0=manualReset, arg1=initialState -> result=handle
    WOW64_OP_SET_EVENT           = 21u, // arg0=handle
    WOW64_OP_WAIT_SINGLE         = 22u, // arg0=handle, arg1=ms -> result=waitStatus
    WOW64_OP_QUERY_TELEMETRY     = 23u, // arg0=outTelemetry32 -> result=bool
    WOW64_OP_GET_FILE_SIZE       = 24u, // arg0=handle -> result=size
};

struct MicaWow64CallFrame {
    uint32_t op;
    uint32_t flags;
    uint64_t arg0;
    uint64_t arg1;
    uint64_t arg2;
    uint64_t arg3;
    uint64_t arg4;
    uint64_t arg5;
    uint64_t result;
    uint32_t lastError;
    uint32_t reserved;
};

// 32-bit Windows MEMORY_BASIC_INFORMATION32 (28 bytes)
struct MicaMemoryBasicInfo32 {
    uint32_t baseAddress;
    uint32_t allocationBase;
    uint32_t allocationProtect;
    uint32_t regionSize;
    uint32_t state;
    uint32_t protect;
    uint32_t type;
};

// ============================================================================
// 5. Ring-0 WoW64 Memory & FS Redirector Syscall Packets (SSNs 0xF5, 0xF6, 0xF7)
// ============================================================================
enum MicaWow64MemAction : uint32_t {
    WOW64_MEM_ALLOC      = 1u,
    WOW64_MEM_FREE       = 2u,
    WOW64_MEM_PROTECT    = 3u,
    WOW64_MEM_QUERY      = 4u,
    WOW64_MEM_LOAD_DLL32 = 5u,
    WOW64_MEM_PING_GATE  = 6u,
};

struct MicaWow64MemReq {
    uint32_t action;
    uint32_t addr32;
    uint32_t size;
    uint32_t allocType;
    uint32_t protect;
    uint32_t outOldProtect;
    uint32_t outBase32;
    uint32_t outRegionSize;
    uint32_t outState;
    uint32_t outProtect;
    uint32_t outType;
    uint32_t reserved;
    char     dllName[64];
};

struct MicaWow64Telemetry {
    uint32_t magic;                  // 0x574F5736 ('WOW6')
    uint32_t wow64Enabled;           // 1
    uint32_t wow64ProcsCreated;      // Total 32-bit PE32 processes launched
    uint32_t wow64ProcsActive;       // Currently active WoW64 processes (0 at idle!)
    uint32_t wow64Pe32Loads;         // Total PE32 images/DLLs mapped <4 GiB
    uint32_t wow64HeavensGateCalls;  // Total live CS=0x23 -> CS=0x33 -> syscall transitions
    uint32_t wow64FsRedirects;       // Total System32 -> SysWOW64 transparent redirects
    uint32_t wow64SysnativeBypasses; // Total Sysnative -> System32 bypasses
    uint32_t wow64LowPagesMapped;    // Total <4 GiB WoW64 PFNs allocated
    uint32_t wow64LowPagesReclaimed; // Total <4 GiB WoW64 PFNs reclaimed
    uint32_t ioWorkItemsQueued;      // WDK IoQueueWorkItem total
    uint32_t ioWorkItemsCompleted;   // WDK IoQueueWorkItem completed
    uint32_t ioWorkItemsActive;      // WDK active work items (0 at idle!)
    uint32_t kTimersArmed;           // WDK KeSetTimer total
    uint32_t kTimersExpired;         // WDK KeReadStateTimer signaled total
    uint32_t kTimersCancelled;       // WDK KeCancelTimer total
    uint32_t ioIs32bitTrueCount;     // WDK IoIs32bitProcess returned 1
    uint32_t ioIs32bitFalseCount;    // WDK IoIs32bitProcess returned 0
    uint32_t wdkExportCount;         // 158
    uint32_t reserved[5];
};

// Architecture-neutral IOCTL 0x002200CC reply (shared by 64-bit micadiag.sys, x64 host, & 32-bit WoW64 callers)
inline constexpr uint32_t MICA_IOCTL_DIAG_WOW64_WDK_AUDIT = 0x002200CCu;

struct MicaWow64WdkAuditReply {
    uint32_t magic;             // 0x57363544 ('W65D')
    uint32_t exportsTested;     // 8
    uint32_t callerIs32Bit;     // 0 from x64, 1 from WoW64!
    uint32_t workItemOk;        // 1
    uint32_t workItemApicId;    // Physical AP core ID
    uint32_t workItemMagic;     // 0x65C0DE55u
    uint32_t timerFireOk;       // 1
    uint32_t timerCancelOk;     // 1
    uint32_t timerDpcFired;     // 1
    uint32_t wdkTotalExports;   // 158
    uint64_t timerElapsedUs;
    uint64_t reserved[2];
};

static_assert(sizeof(MicaPeb32LdrEntry) == 48, "MicaPeb32LdrEntry ABI mismatch");
static_assert(sizeof(MicaPeb32LdrTable) == 16 + 32 * 48, "MicaPeb32LdrTable ABI mismatch");
static_assert(sizeof(MicaWow64CallFrame) == 72, "MicaWow64CallFrame ABI mismatch");
static_assert(sizeof(MicaMemoryBasicInfo32) == 28, "MicaMemoryBasicInfo32 ABI mismatch");
static_assert(sizeof(MicaWow64MemReq) == 112, "MicaWow64MemReq ABI mismatch");
static_assert(sizeof(MicaWow64Telemetry) == 96, "MicaWow64Telemetry ABI mismatch");
static_assert(sizeof(MicaWow64WdkAuditReply) == 64, "MicaWow64WdkAuditReply ABI mismatch");

} // namespace micant::abi
