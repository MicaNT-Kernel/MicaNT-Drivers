// ============================================================================
// MicaNT: Shared Clean-Room Windows NT x64 Debugging (Dbgk/Kd), Event Tracing
//         (ETW), Kernel Notify Callbacks & MDMP Minidump Binary ABI
// (include/micant/shared/abi/dbg_etw.hpp)
//
// Description:
//   Single source of truth for Milestone 62 ABI structures shared across
//   ntoskrnl.exe, dynamic Ring-0 PE32+ drivers (etwdrv.sys, micadiag.sys),
//   System32 DLLs (ntdll.dll, kernel32.dll, advapi32.dll), xperf.exe, and
//   win32_dbg_etw_test.exe.
//
// Clean-Room ISO C++23. Freestanding. Zero host STL.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

// ============================================================================
// 1. Disjoint 8-Bit NT Kernel Handle Tags (Zero Collision with Existing Tags)
// ============================================================================
inline constexpr uint64_t MICA_PROC_HANDLE_TAG   = 0x3A000000ULL;
inline constexpr uint64_t MICA_THREAD_HANDLE_TAG = 0x42000000ULL;
inline constexpr uint64_t MICA_DBG_HANDLE_TAG    = 0x46000000ULL;

// ============================================================================
// 2. Canonical Windows NT Access Masks, Debug Codes & Context Flags
// ============================================================================
inline constexpr uint32_t MICA_PROCESS_TERMINATE          = 0x0001u;
inline constexpr uint32_t MICA_PROCESS_VM_OPERATION       = 0x0008u;
inline constexpr uint32_t MICA_PROCESS_VM_READ            = 0x0010u;
inline constexpr uint32_t MICA_PROCESS_VM_WRITE           = 0x0020u;
inline constexpr uint32_t MICA_PROCESS_QUERY_INFORMATION  = 0x0400u;
inline constexpr uint32_t MICA_PROCESS_SUSPEND_RESUME     = 0x0800u;
inline constexpr uint32_t MICA_PROCESS_ALL_ACCESS         = 0x001FFFFFu;

inline constexpr uint32_t MICA_THREAD_SUSPEND_RESUME      = 0x0002u;
inline constexpr uint32_t MICA_THREAD_GET_CONTEXT         = 0x0008u;
inline constexpr uint32_t MICA_THREAD_SET_CONTEXT         = 0x0010u;
inline constexpr uint32_t MICA_THREAD_QUERY_INFORMATION   = 0x0040u;
inline constexpr uint32_t MICA_THREAD_ALL_ACCESS          = 0x001FFFFFu;

inline constexpr uint32_t MICA_DBG_EVENT_EXCEPTION        = 1u;
inline constexpr uint32_t MICA_DBG_EVENT_CREATE_THREAD    = 2u;
inline constexpr uint32_t MICA_DBG_EVENT_CREATE_PROCESS   = 3u;
inline constexpr uint32_t MICA_DBG_EVENT_EXIT_THREAD      = 4u;
inline constexpr uint32_t MICA_DBG_EVENT_EXIT_PROCESS     = 5u;
inline constexpr uint32_t MICA_DBG_EVENT_LOAD_DLL         = 6u;
inline constexpr uint32_t MICA_DBG_EVENT_UNLOAD_DLL       = 7u;
inline constexpr uint32_t MICA_DBG_EVENT_OUTPUT_STRING    = 8u;

inline constexpr uint32_t MICA_DBG_CONTINUE               = 0x00010002u;
inline constexpr uint32_t MICA_DBG_EXCEPTION_NOT_HANDLED  = 0x80010001u;

inline constexpr uint32_t MICA_CTX64_CONTROL              = 0x00100001u;
inline constexpr uint32_t MICA_CTX64_INTEGER              = 0x00100002u;
inline constexpr uint32_t MICA_CTX64_SEGMENTS             = 0x00100004u;
inline constexpr uint32_t MICA_CTX64_DEBUG_REGISTERS      = 0x00100010u;
inline constexpr uint32_t MICA_CTX64_ALL                  = 0x0010001Fu;

inline constexpr uint32_t MICA_PEB_BEING_DEBUGGED_OFFSET  = 0x02u;

// ============================================================================
// 3. Syscall Opcodes (SSN 0xED..0xF0)
// ============================================================================
// SSN 0xED: NtProcessVmContextOpMica
inline constexpr uint32_t MICA_VMCTX_OP_OPEN_PROCESS      = 1u;
inline constexpr uint32_t MICA_VMCTX_OP_OPEN_THREAD       = 2u;
inline constexpr uint32_t MICA_VMCTX_OP_READ_VM           = 3u;
inline constexpr uint32_t MICA_VMCTX_OP_WRITE_VM          = 4u;
inline constexpr uint32_t MICA_VMCTX_OP_GET_CONTEXT       = 5u;
inline constexpr uint32_t MICA_VMCTX_OP_SET_CONTEXT       = 6u;
inline constexpr uint32_t MICA_VMCTX_OP_SUSPEND_THREAD    = 7u;
inline constexpr uint32_t MICA_VMCTX_OP_RESUME_THREAD     = 8u;
inline constexpr uint32_t MICA_VMCTX_OP_CHECK_REMOTE_DBG  = 9u;
inline constexpr uint32_t MICA_VMCTX_OP_FLUSH_ICACHE      = 10u;

// SSN 0xEE: NtDebugOpMica
inline constexpr uint32_t MICA_DBG_OP_CREATE_OBJECT       = 1u;
inline constexpr uint32_t MICA_DBG_OP_ATTACH_PROCESS      = 2u;
inline constexpr uint32_t MICA_DBG_OP_DETACH_PROCESS      = 3u;
inline constexpr uint32_t MICA_DBG_OP_WAIT_EVENT          = 4u;
inline constexpr uint32_t MICA_DBG_OP_CONTINUE_EVENT      = 5u;
inline constexpr uint32_t MICA_DBG_OP_OUTPUT_STRING       = 6u;
inline constexpr uint32_t MICA_DBG_OP_QUERY_TELEMETRY     = 7u;

// SSN 0xEF: NtEtwOpMica
inline constexpr uint32_t MICA_ETW_OP_START_TRACE         = 1u;
inline constexpr uint32_t MICA_ETW_OP_STOP_TRACE          = 2u;
inline constexpr uint32_t MICA_ETW_OP_QUERY_TRACE         = 3u;
inline constexpr uint32_t MICA_ETW_OP_QUERY_ALL_TRACES    = 4u;
inline constexpr uint32_t MICA_ETW_OP_ENABLE_PROVIDER     = 5u;
inline constexpr uint32_t MICA_ETW_OP_REGISTER_PROVIDER   = 6u;
inline constexpr uint32_t MICA_ETW_OP_UNREGISTER_PROVIDER = 7u;
inline constexpr uint32_t MICA_ETW_OP_WRITE_EVENT         = 8u;
inline constexpr uint32_t MICA_ETW_OP_READ_EVENTS         = 9u;
inline constexpr uint32_t MICA_ETW_OP_QUERY_TELEMETRY     = 10u;

// ETW Trace Levels
inline constexpr uint8_t MICA_TRACE_LEVEL_CRITICAL        = 1u;
inline constexpr uint8_t MICA_TRACE_LEVEL_ERROR           = 2u;
inline constexpr uint8_t MICA_TRACE_LEVEL_WARNING         = 3u;
inline constexpr uint8_t MICA_TRACE_LEVEL_INFORMATION     = 4u;
inline constexpr uint8_t MICA_TRACE_LEVEL_VERBOSE         = 5u;

// ETW Control Codes (EVENT_CONTROL_CODE_*)
inline constexpr uint32_t MICA_ETW_CTRL_DISABLE_PROVIDER  = 0u;
inline constexpr uint32_t MICA_ETW_CTRL_ENABLE_PROVIDER   = 1u;

// ETW Event IDs for built-in kernel providers
inline constexpr uint16_t MICA_ETW_EID_PROC_START         = 1u;
inline constexpr uint16_t MICA_ETW_EID_PROC_STOP          = 2u;
inline constexpr uint16_t MICA_ETW_EID_IMAGE_LOAD         = 5u;
inline constexpr uint16_t MICA_ETW_EID_IMAGE_UNLOAD       = 6u;
inline constexpr uint16_t MICA_ETW_EID_DBG_EVENT          = 10u;
inline constexpr uint16_t MICA_ETW_EID_MINIDUMP           = 11u;

// MDMP Minidump Constants (Canonical Windows MDMP Header)
inline constexpr uint32_t MICA_MDMP_SIGNATURE             = 0x504D444Du; // 'MDMP'
inline constexpr uint16_t MICA_MDMP_VERSION               = 0xA793u;
inline constexpr uint32_t MICA_MDMP_STREAM_THREAD_LIST    = 3u;
inline constexpr uint32_t MICA_MDMP_STREAM_MODULE_LIST    = 4u;
inline constexpr uint32_t MICA_MDMP_STREAM_MEMORY_LIST    = 5u;
inline constexpr uint32_t MICA_MDMP_STREAM_EXCEPTION      = 6u;
inline constexpr uint32_t MICA_MDMP_STREAM_SYSTEM_INFO    = 7u;

#pragma pack(push, 1)

struct MicaGuid {
    uint32_t data1{0};
    uint16_t data2{0};
    uint16_t data3{0};
    uint8_t  data4[8]{};
};

inline bool micaGuidEqual(const MicaGuid& a, const MicaGuid& b) noexcept {
    if (a.data1 != b.data1 || a.data2 != b.data2 || a.data3 != b.data3) return false;
    for (size_t i = 0; i < 8; ++i) {
        if (a.data4[i] != b.data4[i]) return false;
    }
    return true;
}

// Canonical Windows Kernel ETW Provider GUIDs
inline constexpr MicaGuid MICA_ETW_GUID_KERNEL_PROCESS {
    0x22FB2CD6u, 0x0E7Bu, 0x422Bu, { 0xA0u, 0xC7u, 0x2Fu, 0xADu, 0x1Fu, 0xD0u, 0xE7u, 0x16u }
};
inline constexpr MicaGuid MICA_ETW_GUID_KERNEL_IMAGE {
    0x2CB15D1Du, 0x5FC1u, 0x11D2u, { 0xABu, 0xE1u, 0x00u, 0xA0u, 0xC9u, 0x11u, 0xF5u, 0x18u }
};
inline constexpr MicaGuid MICA_ETW_GUID_KERNEL_DEBUG {
    0xB47C8B31u, 0x62A1u, 0x4D62u, { 0x9Fu, 0x1Eu, 0x4Du, 0x49u, 0x43u, 0x41u, 0x44u, 0x42u }
};
inline constexpr MicaGuid MICA_ETW_GUID_ETWDRV_PROVIDER {
    0xE7D20062u, 0x4D49u, 0x4341u, { 0x4Eu, 0x54u, 0x45u, 0x54u, 0x57u, 0x44u, 0x52u, 0x56u }
};

struct MicaEtwEventDescriptor {
    uint16_t id{0};
    uint8_t  version{1};
    uint8_t  channel{0};
    uint8_t  level{MICA_TRACE_LEVEL_INFORMATION};
    uint8_t  opcode{0};
    uint16_t task{0};
    uint64_t keyword{1ULL};
};

struct MicaEtwEventRecord {
    uint64_t timestampQpc{0};
    uint64_t keywords{0};
    MicaGuid providerId{};
    uint32_t processId{0};
    uint32_t threadId{0};
    uint16_t eventId{0};
    uint8_t  level{0};
    uint8_t  opcode{0};
    uint8_t  version{0};
    uint8_t  cpuCore{0};
    uint16_t payloadLength{0};
    uint32_t sequenceNumber{0};
    uint32_t sessionId{0};
    uint8_t  payload[72]{};
};

struct MicaEtwSessionInfo {
    uint32_t sessionId{0};
    uint32_t ownerPid{0};
    uint32_t active{0};
    uint32_t isKernelLogger{0};
    uint32_t eventsWritten{0};
    uint32_t eventsLost{0};
    uint32_t bufferedEvents{0};
    uint32_t enabledProviderCount{0};
    char     sessionName[64]{};
};

struct MicaEtwTelemetry {
    uint32_t magic{0x45543632u};     // 'ET62'
    uint32_t activeSessions{0};
    uint32_t activeUserSessions{0};
    uint32_t activeProviders{0};
    uint32_t activeUserProviders{0};
    uint32_t activeKernelProviders{0};
    uint32_t activePsNotifyCbs{0};
    uint32_t activeImgNotifyCbs{0};
    uint64_t totalEventsEmitted{0};
    uint64_t totalKernelEvents{0};
    uint64_t totalUserEvents{0};
    uint64_t totalPsNotifyCalls{0};
    uint64_t totalImgNotifyCalls{0};
    uint32_t totalReclaimedOnExit{0};
    uint32_t reserved{0};
};

struct MicaThreadContext64 {
    uint32_t contextFlags{MICA_CTX64_ALL};
    uint32_t pad0{0};
    uint64_t dr0{0};
    uint64_t dr1{0};
    uint64_t dr2{0};
    uint64_t dr3{0};
    uint64_t dr6{0};
    uint64_t dr7{0};
    uint64_t rax{0};
    uint64_t rbx{0};
    uint64_t rcx{0};
    uint64_t rdx{0};
    uint64_t rsi{0};
    uint64_t rdi{0};
    uint64_t rbp{0};
    uint64_t rsp{0};
    uint64_t r8{0};
    uint64_t r9{0};
    uint64_t r10{0};
    uint64_t r11{0};
    uint64_t r12{0};
    uint64_t r13{0};
    uint64_t r14{0};
    uint64_t r15{0};
    uint64_t rip{0};
    uint64_t rflags{0};
    uint64_t segCs{0};
    uint64_t segSs{0};
    uint64_t reserved[5]{};
};

struct MicaDebugEvent {
    uint32_t dwDebugEventCode{0};
    uint32_t dwProcessId{0};
    uint32_t dwThreadId{0};
    uint32_t firstChance{1};
    uint32_t exceptionCode{0};
    uint32_t exitCode{0};
    uint64_t exceptionAddress{0};
    uint64_t baseOfImage{0};
    uint64_t startAddress{0};
    uint64_t stringRemoteVa{0};
    uint32_t stringLength{0};
    uint32_t stringIsUnicode{0};
    char     inlineText[64]{};
};

struct MicaDbgTelemetry {
    uint32_t magic{0x44423632u};     // 'DB62'
    uint32_t activeDebugObjects{0};
    uint32_t activeProcHandles{0};
    uint32_t activeThreadHandles{0};
    uint32_t totalDebugEventsQueued{0};
    uint32_t totalBreakpointsHit{0};
    uint32_t totalSingleStepsHit{0};
    uint32_t totalOutputStrings{0};
    uint64_t totalVmReads{0};
    uint64_t totalVmWrites{0};
    uint64_t totalContextOps{0};
    uint32_t totalMinidumpsWritten{0};
    uint32_t totalHandlesReclaimed{0};
    uint32_t kdDebuggerEnabled{0};
    uint32_t reserved[3]{};
};

struct MicaProcVmCtxReq {
    uint32_t op{0};
    uint32_t desiredAccess{0};
    uint32_t targetPidOrTid{0};
    uint32_t outStatus{0};
    uint64_t handle{0};
    uint64_t remoteVa{0};
    uint64_t localBufVa{0};
    uint64_t byteLength{0};
    uint64_t outValue{0};
};

struct MicaDebugOpReq {
    uint32_t op{0};
    uint32_t targetPid{0};
    uint32_t targetTid{0};
    uint32_t param32{0};             // continueStatus / timeoutMs / isUnicode
    uint64_t debugHandle{0};
    uint64_t userBufVa{0};
    uint32_t userBufLen{0};
    uint32_t outStatus{0};
    uint64_t outValue{0};
};

struct MicaEtwOpReq {
    uint32_t op{0};
    uint32_t sessionId{0};
    uint64_t handleOrReg{0};
    MicaGuid providerGuid{};
    MicaEtwEventDescriptor desc{};
    uint64_t matchAnyKeyword{0xFFFFFFFFFFFFFFFFULL};
    uint32_t controlCode{0};
    uint8_t  level{MICA_TRACE_LEVEL_VERBOSE};
    uint8_t  pad[3]{};
    uint64_t userBufVa{0};
    uint32_t userBufLen{0};
    uint32_t outCount{0};
    uint32_t outStatus{0};
    uint32_t cursorSeq{0};
    char     name[64]{};
};

struct MicaCrashDumpReq {
    uint32_t targetPid{0};           // 0 = current process
    uint32_t exceptionCode{0};
    uint64_t exceptionAddress{0};
    uint32_t dumpFlags{0};
    uint32_t outStatus{0};
    uint32_t outBytesWritten{0};
    uint32_t outStreamCount{0};
    uint32_t outCrc32{0};
    uint32_t reserved{0};
    char     ntfsPath[96]{};
};

// WDK Kernel Notify Callback Structs (136-Export WDK)
struct MicaPsCreateNotifyInfo {
    uint32_t processId{0};
    uint32_t parentProcessId{0};
    uint32_t creatingThreadId{0};
    uint32_t isCreate{0};            // 1 = create, 0 = exit
    uint32_t exitStatus{0};
    uint32_t reserved{0};
    const char* imageName{nullptr};
};

struct MicaPsImageInfo {
    uint64_t imageBase{0};
    uint32_t imageSize{0};
    uint32_t isKernelDriver{0};      // 1 = .sys in PML4[501], 0 = Ring-3 PE/DLL
    uint32_t processId{0};
    uint32_t reserved{0};
    const char* imageName{nullptr};
};

// Authentic Windows MDMP Minidump Binary On-Disk Structures
struct MicaMdmpHeader {
    uint32_t signature{MICA_MDMP_SIGNATURE};
    uint16_t version{MICA_MDMP_VERSION};
    uint16_t implVersion{0x0062u};
    uint32_t numberOfStreams{5u};
    uint32_t streamDirectoryRva{32u};
    uint32_t checkSum{0};
    uint32_t timeDateStamp{0};
    uint64_t flags{0};
};

struct MicaMdmpDirectory {
    uint32_t streamType{0};
    uint32_t dataSize{0};
    uint32_t rva{0};
};

struct MicaMdmpSystemInfo {
    uint16_t processorArchitecture{9u}; // PROCESSOR_ARCHITECTURE_AMD64
    uint16_t processorLevel{6u};
    uint16_t processorRevision{0x0062u};
    uint8_t  numberOfProcessors{4u};
    uint8_t  productType{1u};           // VER_NT_WORKSTATION
    uint32_t majorVersion{10u};
    uint32_t minorVersion{0u};
    uint32_t buildNumber{26100u};
    uint32_t platformId{2u};            // VER_PLATFORM_WIN32_NT
    uint32_t csdVersionRva{0};
    uint16_t suiteMask{0x0100u};
    uint16_t reserved2{0};
    uint32_t cpuVendor[3]{ 0x756E6547u, 0x49656E69u, 0x6C65746Eu };
    uint32_t cpuVersionInfo{0};
    uint32_t cpuFeatureInfo{0};
    uint32_t amdExtendedFeatures{0};
};

struct MicaMdmpThreadEntry {
    uint32_t threadId{0};
    uint32_t suspendCount{0};
    uint32_t priorityClass{0};
    uint32_t priority{0};
    uint64_t tebVa{0};
    uint64_t stackStartVa{0};
    uint32_t stackDataSize{0};
    uint32_t stackDataRva{0};
    uint32_t contextDataSize{0};
    uint32_t contextDataRva{0};
};

struct MicaMdmpModuleEntry {
    uint64_t baseOfImage{0};
    uint32_t sizeOfImage{0};
    uint32_t checkSum{0};
    uint32_t timeDateStamp{0};
    uint32_t moduleNameRva{0};
    uint64_t entryPointVa{0};
    uint32_t pdataRva{0};
    uint32_t pdataSize{0};
};

struct MicaMdmpExceptionStream {
    uint32_t threadId{0};
    uint32_t alignment{0};
    uint32_t exceptionCode{0};
    uint32_t exceptionFlags{0};
    uint64_t exceptionAddress{0};
    uint32_t numberParameters{0};
    uint32_t reserved{0};
    uint64_t param0{0};
    uint64_t param1{0};
    uint32_t contextDataSize{0};
    uint32_t contextDataRva{0};
};

struct MicaMdmpMemoryDesc {
    uint64_t startOfMemoryRange{0};
    uint32_t dataSize{0};
    uint32_t rva{0};
};

#pragma pack(pop)

using MicaPsCreateProcessNotifyExFn = void (*)(MicaPsCreateNotifyInfo* info) noexcept;
using MicaPsLoadImageNotifyFn       = void (*)(const MicaPsImageInfo* info) noexcept;

static_assert(sizeof(MicaGuid) == 16, "MicaGuid ABI mismatch");
static_assert(sizeof(MicaEtwEventDescriptor) == 16, "MicaEtwEventDescriptor ABI mismatch");
static_assert(sizeof(MicaEtwEventRecord) == 128, "MicaEtwEventRecord ABI mismatch");
static_assert(sizeof(MicaEtwSessionInfo) == 96, "MicaEtwSessionInfo ABI mismatch");
static_assert(sizeof(MicaEtwTelemetry) == 80, "MicaEtwTelemetry ABI mismatch");
static_assert(sizeof(MicaThreadContext64) == 256, "MicaThreadContext64 ABI mismatch");
static_assert(sizeof(MicaDebugEvent) == 128, "MicaDebugEvent ABI mismatch");
static_assert(sizeof(MicaDbgTelemetry) == 80, "MicaDbgTelemetry ABI mismatch");
static_assert(sizeof(MicaProcVmCtxReq) == 56, "MicaProcVmCtxReq ABI mismatch");
static_assert(sizeof(MicaDebugOpReq) == 48, "MicaDebugOpReq ABI mismatch");
static_assert(sizeof(MicaEtwOpReq) == 152, "MicaEtwOpReq ABI mismatch");
static_assert(sizeof(MicaCrashDumpReq) == 136, "MicaCrashDumpReq ABI mismatch");
static_assert(sizeof(MicaMdmpHeader) == 32, "MicaMdmpHeader ABI mismatch");
static_assert(sizeof(MicaMdmpDirectory) == 12, "MicaMdmpDirectory ABI mismatch");
static_assert(sizeof(MicaMdmpSystemInfo) == 56, "MicaMdmpSystemInfo ABI mismatch");
static_assert(sizeof(MicaMdmpThreadEntry) == 48, "MicaMdmpThreadEntry ABI mismatch");
static_assert(sizeof(MicaMdmpModuleEntry) == 40, "MicaMdmpModuleEntry ABI mismatch");
static_assert(sizeof(MicaMdmpExceptionStream) == 56, "MicaMdmpExceptionStream ABI mismatch");
static_assert(sizeof(MicaMdmpMemoryDesc) == 16, "MicaMdmpMemoryDesc ABI mismatch");

} // namespace micant::abi
