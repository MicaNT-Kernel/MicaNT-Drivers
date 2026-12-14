// ============================================================================
// MicaNT: Canonical NT Object Manager, Per-Process Handle Table & Kernel
//         Dispatcher Synchronization ABI (include/micant/shared/abi/sync.hpp)
//
// Description:
//   Zero-STL freestanding ABI shared across Ring-0 ntoskrnl.exe, Ring-3
//   ntdll.dll, kernel32.dll, and native Win32 applications for authentic
//   Windows NT Object Manager (Ob) handles & Kernel Dispatcher Objects (Ke):
//     - Named / anonymous Manual-Reset & Auto-Reset Events
//     - Named / anonymous Mutexes (Mutants) with ownership, recursion &
//       hardware crash-exit abandonment (STATUS_ABANDONED_WAIT_0)
//     - Named / anonymous Semaphores with max-count enforcement
//     - Hardware HPET / 100 Hz LAPIC Waitable Timers
//     - Per-process handle tables, handle inheritance, NtDuplicateObject,
//       OBJ_PROTECT_FROM_CLOSE, NtQueryObject & NtWaitForMultipleObjects
//
// Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
// ============================================================================

#pragma once

#include <cstdint>

namespace micant::abi {

// Unique 8-bit handle tag for per-process Object Manager handles (disjoint from
// 0x40=SMP Thread, 0x50=RegKey, 0x5E=Section, 0x60=TCP, 0x61=UDP, 0x70=Audio)
inline constexpr uint64_t MICA_OB_HANDLE_TAG = 0x30000000ULL;

// Canonical NT Wait & Sync Status Codes
inline constexpr uint32_t MICA_STATUS_SUCCESS                 = 0x00000000u;
inline constexpr uint32_t MICA_STATUS_WAIT_0                  = 0x00000000u;
inline constexpr uint32_t MICA_STATUS_ABANDONED_WAIT_0        = 0x00000080u;
inline constexpr uint32_t MICA_STATUS_TIMEOUT                 = 0x00000102u;
inline constexpr uint32_t MICA_STATUS_OBJECT_NAME_EXISTS      = 0x40000000u;
inline constexpr uint32_t MICA_STATUS_UNSUCCESSFUL            = 0xC0000001u;
inline constexpr uint32_t MICA_STATUS_INVALID_HANDLE          = 0xC0000008u;
inline constexpr uint32_t MICA_STATUS_INVALID_PARAMETER       = 0xC000000Du;
inline constexpr uint32_t MICA_STATUS_ACCESS_DENIED           = 0xC0000022u;
inline constexpr uint32_t MICA_STATUS_OBJECT_TYPE_MISMATCH    = 0xC0000024u;
inline constexpr uint32_t MICA_STATUS_OBJECT_NAME_NOT_FOUND   = 0xC0000034u;
inline constexpr uint32_t MICA_STATUS_OBJECT_NAME_COLLISION   = 0xC0000035u;
inline constexpr uint32_t MICA_STATUS_OBJECT_PATH_NOT_FOUND   = 0xC000003Au;
inline constexpr uint32_t MICA_STATUS_MUTANT_NOT_OWNED        = 0xC0000046u;
inline constexpr uint32_t MICA_STATUS_SEMAPHORE_LIMIT_EXCEEDED = 0xC0000047u;
inline constexpr uint32_t MICA_STATUS_INSUFFICIENT_RESOURCES  = 0xC000009Au;
inline constexpr uint32_t MICA_STATUS_TOO_MANY_LINKS          = 0xC000009Eu;
inline constexpr uint32_t MICA_STATUS_NOT_SAME_OBJECT         = 0xC00000A5u;
inline constexpr uint32_t MICA_STATUS_NO_MORE_ENTRIES         = 0x8000001Au;
inline constexpr uint32_t MICA_STATUS_HANDLE_NOT_CLOSABLE     = 0xC0000235u;

// Authentic Windows NT Access Rights for Synchronization Objects
inline constexpr uint32_t MICA_SYNCHRONIZE                    = 0x00100000u;
inline constexpr uint32_t MICA_STANDARD_RIGHTS_REQUIRED       = 0x000F0000u;
inline constexpr uint32_t MICA_EVENT_QUERY_STATE              = 0x00000001u;
inline constexpr uint32_t MICA_EVENT_MODIFY_STATE             = 0x00000002u;
inline constexpr uint32_t MICA_EVENT_ALL_ACCESS               = 0x001F0003u;
inline constexpr uint32_t MICA_MUTANT_QUERY_STATE             = 0x00000001u;
inline constexpr uint32_t MICA_MUTANT_ALL_ACCESS              = 0x001F0001u;
inline constexpr uint32_t MICA_SEMAPHORE_QUERY_STATE          = 0x00000001u;
inline constexpr uint32_t MICA_SEMAPHORE_MODIFY_STATE         = 0x00000002u;
inline constexpr uint32_t MICA_SEMAPHORE_ALL_ACCESS           = 0x001F0003u;
inline constexpr uint32_t MICA_TIMER_QUERY_STATE              = 0x00000001u;
inline constexpr uint32_t MICA_TIMER_MODIFY_STATE             = 0x00000002u;
inline constexpr uint32_t MICA_TIMER_ALL_ACCESS               = 0x001F0003u;
inline constexpr uint32_t MICA_DIRECTORY_QUERY                = 0x00000001u;
inline constexpr uint32_t MICA_DIRECTORY_TRAVERSE             = 0x00000002u;
inline constexpr uint32_t MICA_DIRECTORY_CREATE_OBJECT        = 0x00000004u;
inline constexpr uint32_t MICA_DIRECTORY_CREATE_SUBDIRECTORY  = 0x00000008u;
inline constexpr uint32_t MICA_DIRECTORY_ALL_ACCESS           = 0x000F000Fu;
inline constexpr uint32_t MICA_SYMBOLIC_LINK_QUERY            = 0x00000001u;
inline constexpr uint32_t MICA_SYMBOLIC_LINK_ALL_ACCESS       = 0x000F0001u;

// Authentic Handle / Duplicate / Object Attributes
inline constexpr uint32_t MICA_OBJ_INHERIT                    = 0x00000002u;
inline constexpr uint32_t MICA_OBJ_PROTECT_FROM_CLOSE         = 0x00000004u;
inline constexpr uint32_t MICA_OBJ_PERMANENT                  = 0x00000010u;
inline constexpr uint32_t MICA_OBJ_CASE_INSENSITIVE           = 0x00000040u;
inline constexpr uint32_t MICA_HANDLE_FLAG_INHERIT            = 0x00000001u;
inline constexpr uint32_t MICA_HANDLE_FLAG_PROTECT_FROM_CLOSE = 0x00000002u;
inline constexpr uint32_t MICA_DUPLICATE_CLOSE_SOURCE         = 0x00000001u;
inline constexpr uint32_t MICA_DUPLICATE_SAME_ACCESS          = 0x00000002u;

// NT WAIT_TYPE
inline constexpr uint32_t MICA_WAIT_ALL                       = 0u;
inline constexpr uint32_t MICA_WAIT_ANY                       = 1u;
inline constexpr uint32_t MICA_MAX_WAIT_OBJECTS               = 16u;

// NtQueryObject Information Classes
inline constexpr uint32_t MICA_OBJECT_BASIC_INFO_CLASS        = 0u;
inline constexpr uint32_t MICA_OBJECT_NAME_INFO_CLASS         = 1u;
inline constexpr uint32_t MICA_OBJECT_TYPE_INFO_CLASS         = 2u;
inline constexpr uint32_t MICA_OBJECT_TYPES_INFO_CLASS        = 3u;
inline constexpr uint32_t MICA_OBJECT_HANDLE_FLAG_CLASS       = 4u;
inline constexpr uint32_t MICA_OBJECT_TELEMETRY_INFO_CLASS    = 5u;

// Milestone 49 Ob/Sync Syscall Sub-Operations
inline constexpr uint32_t MICA_DIR_OP_CREATE                  = 1u;
inline constexpr uint32_t MICA_DIR_OP_OPEN                    = 2u;
inline constexpr uint32_t MICA_DIR_OP_QUERY                   = 3u;
inline constexpr uint32_t MICA_SYMLINK_OP_CREATE              = 1u;
inline constexpr uint32_t MICA_SYMLINK_OP_OPEN                = 2u;
inline constexpr uint32_t MICA_SYMLINK_OP_QUERY               = 3u;
inline constexpr uint32_t MICA_SYMLINK_OP_RESOLVE             = 4u;
inline constexpr uint32_t MICA_PERM_OP_MAKE_PERMANENT         = 1u;
inline constexpr uint32_t MICA_PERM_OP_MAKE_TEMPORARY         = 2u;
inline constexpr uint32_t MICA_PERM_OP_COMPARE_HANDLES        = 3u;
inline constexpr uint32_t MICA_WAKE_ADDR_SINGLE               = 1u;
inline constexpr uint32_t MICA_WAKE_ADDR_ALL                  = 2u;

enum class MicaDispatcherType : uint32_t {
    Unknown              = 0,
    EventNotification    = 1, // Manual-reset event
    EventSynchronization = 2, // Auto-reset event
    Mutant               = 3, // Mutex with ownership, recursion & abandonment
    Semaphore            = 4, // Counting semaphore with max limit
    TimerNotification    = 5, // Manual-reset waitable timer
    TimerSynchronization = 6, // Auto-reset waitable timer
    Directory            = 7, // NT Object Manager Directory Object (\Device, \BaseNamedObjects, ...)
    SymbolicLink         = 8  // NT Object Manager Symbolic Link Object
};

struct MicaCreateEventReq {
    char     name[64]{};
    uint32_t desiredAccess{MICA_EVENT_ALL_ACCESS};
    uint32_t eventType{0};        // 0 = Notification (manual-reset), 1 = Synchronization (auto-reset)
    uint32_t initialState{0};
    uint32_t handleAttributes{0}; // MICA_OBJ_INHERIT | MICA_OBJ_PROTECT_FROM_CLOSE
    uint64_t outHandle{0};
};
static_assert(sizeof(MicaCreateEventReq) == 88);

struct MicaCreateMutantReq {
    char     name[64]{};
    uint32_t desiredAccess{MICA_MUTANT_ALL_ACCESS};
    uint32_t initialOwner{0};
    uint32_t handleAttributes{0};
    uint32_t reserved{0};
    uint64_t outHandle{0};
};
static_assert(sizeof(MicaCreateMutantReq) == 88);

struct MicaCreateSemaphoreReq {
    char     name[64]{};
    uint32_t desiredAccess{MICA_SEMAPHORE_ALL_ACCESS};
    int32_t  initialCount{0};
    int32_t  maximumCount{1};
    uint32_t handleAttributes{0};
    uint64_t outHandle{0};
};
static_assert(sizeof(MicaCreateSemaphoreReq) == 88);

struct MicaCreateTimerReq {
    char     name[64]{};
    uint32_t desiredAccess{MICA_TIMER_ALL_ACCESS};
    uint32_t timerType{0}; // 0 = Notification (manual-reset), 1 = Synchronization (auto-reset)
    uint32_t handleAttributes{0};
    uint32_t reserved{0};
    uint64_t outHandle{0};
};
static_assert(sizeof(MicaCreateTimerReq) == 88);

struct MicaSetTimerReq {
    uint64_t handle{0};
    uint64_t dueTimeMs{0}; // Relative delay in milliseconds
    uint32_t periodMs{0};  // 0 = one-shot, >0 = periodic ms
    uint32_t outPreviousState{0};
};
static_assert(sizeof(MicaSetTimerReq) == 24);

struct MicaOpenSyncObjReq {
    char     name[64]{};
    uint32_t desiredAccess{0};
    uint32_t expectedKind{0};     // 1=Event, 2=Mutant, 3=Semaphore, 4=Timer
    uint32_t handleAttributes{0}; // MICA_OBJ_INHERIT
    uint32_t reserved{0};
    uint64_t outHandle{0};
};
static_assert(sizeof(MicaOpenSyncObjReq) == 88);

struct MicaDuplicateObjectReq {
    uint64_t sourceProcessHandle{0}; // ~0ULL = current process, else PID
    uint64_t sourceHandle{0};
    uint64_t targetProcessHandle{0}; // ~0ULL = current process, else PID
    uint32_t desiredAccess{0};
    uint32_t handleAttributes{0};
    uint32_t options{0};             // MICA_DUPLICATE_CLOSE_SOURCE | MICA_DUPLICATE_SAME_ACCESS
    uint32_t reserved{0};
    uint64_t outTargetHandle{0};
};
static_assert(sizeof(MicaDuplicateObjectReq) == 48);

struct MicaWaitMultipleReq {
    uint32_t count{0};
    uint32_t waitType{MICA_WAIT_ANY}; // 0 = WaitAll, 1 = WaitAny
    uint64_t timeoutMs{0xFFFFFFFFULL};
    uint64_t handles[MICA_MAX_WAIT_OBJECTS]{};
};
static_assert(sizeof(MicaWaitMultipleReq) == 144);

struct MicaObjectBasicInfo {
    uint32_t objectType{0};       // MicaDispatcherType
    uint32_t handleCount{0};
    uint32_t pointerCount{0};
    int32_t  signalState{0};
    uint32_t ownerPid{0};
    uint32_t recursionCount{0};
    int32_t  maximumCount{0};
    uint32_t abandoned{0};
    uint32_t handleAttributes{0}; // MICA_OBJ_INHERIT | MICA_OBJ_PROTECT_FROM_CLOSE
    uint32_t grantedAccess{0};
    char     name[64]{};
};
static_assert(sizeof(MicaObjectBasicInfo) == 104);

struct MicaObTelemetry {
    uint32_t activeObjects{0};
    uint32_t activeHandles{0};
    uint64_t totalCreated{0};
    uint64_t totalDestroyed{0};
    uint64_t totalHandlesOpened{0};
    uint64_t totalHandlesClosed{0};
    uint64_t totalDuplicated{0};
    uint64_t totalInherited{0};
    uint64_t totalWaitBlocks{0};
    uint64_t totalWaitWakeups{0};
    uint64_t totalTimeouts{0};
    uint64_t totalAbandoned{0};
    uint64_t totalTimerFires{0};
};
static_assert(sizeof(MicaObTelemetry) == 96);

// ============================================================================
// Milestone 49: Full NT Object Manager Namespace, OBJECT_TYPE & Modern Sync ABI
// ============================================================================

struct MicaDirectoryObjReq {
    char     path[128]{};
    uint32_t op{0};               // MICA_DIR_OP_CREATE / OPEN / QUERY
    uint32_t desiredAccess{MICA_DIRECTORY_ALL_ACCESS};
    uint32_t handleAttributes{0}; // MICA_OBJ_PERMANENT | MICA_OBJ_INHERIT | MICA_OBJ_PROTECT_FROM_CLOSE
    uint32_t reserved{0};
    uint64_t handle{0};           // out for Create/Open; in for Query
};
static_assert(sizeof(MicaDirectoryObjReq) == 152);

struct MicaDirectoryEnumEntry {
    char     name[64]{};
    char     typeName[24]{};
    uint32_t objectType{0};
    uint32_t permanent{0};
};
static_assert(sizeof(MicaDirectoryEnumEntry) == 96);

struct MicaDirectoryQueryResp {
    uint32_t               count{0};
    uint32_t               totalEntries{0};
    MicaDirectoryEnumEntry entries[16]{};
};
static_assert(sizeof(MicaDirectoryQueryResp) == 1544);

struct MicaSymlinkObjReq {
    char     path[128]{};
    char     target[128]{};
    uint32_t op{0};               // MICA_SYMLINK_OP_CREATE / OPEN / QUERY / RESOLVE
    uint32_t desiredAccess{MICA_SYMBOLIC_LINK_ALL_ACCESS};
    uint32_t handleAttributes{0};
    uint32_t outHopCount{0};
    uint64_t handle{0};
};
static_assert(sizeof(MicaSymlinkObjReq) == 280);

struct MicaObjectNameInfo {
    uint32_t nameLength{0};
    uint32_t reserved{0};
    char     fullPath[128]{};
};
static_assert(sizeof(MicaObjectNameInfo) == 136);

struct MicaObjectTypeInfo {
    char     typeName[32]{};
    uint32_t typeIndex{0};
    uint32_t totalObjects{0};
    uint32_t totalHandles{0};
    uint32_t peakObjects{0};
    uint32_t peakHandles{0};
    uint32_t validAccessMask{0};
    uint32_t poolType{0};
    uint32_t defaultNonPagedCharge{0};
};
static_assert(sizeof(MicaObjectTypeInfo) == 64);

struct MicaObjectTypesInfo {
    uint32_t           numberOfTypes{0};
    uint32_t           reserved{0};
    MicaObjectTypeInfo types[8]{};
};
static_assert(sizeof(MicaObjectTypesInfo) == 520);

struct MicaSignalAndWaitReq {
    uint64_t signalHandle{0};
    uint64_t waitHandle{0};
    uint64_t timeoutMs{0xFFFFFFFFULL};
    uint32_t alertable{0};
    uint32_t reserved{0};
};
static_assert(sizeof(MicaSignalAndWaitReq) == 32);

struct MicaWaitAddressReq {
    uint64_t addressVa{0};
    uint64_t compareValue{0};
    uint32_t valueSize{4}; // 1, 2, 4, or 8 bytes
    uint32_t reserved{0};
    uint64_t timeoutMs{0xFFFFFFFFULL};
};
static_assert(sizeof(MicaWaitAddressReq) == 32);

struct MicaObFullTelemetry {
    uint32_t magic{0x4F423439u}; // 'OB49'
    uint32_t activeObjects{0};
    uint32_t activeHandles{0};
    uint32_t activeDirectories{0};
    uint32_t activeSymlinks{0};
    uint32_t permanentObjects{0};
    uint32_t bootNamespaceEntries{0};
    uint32_t registeredObjectTypes{0};
    uint32_t activeAddressWaiters{0};
    uint32_t reserved{0};
    uint64_t totalPulseEvents{0};
    uint64_t totalSignalAndWaits{0};
    uint64_t totalAddressWaits{0};
    uint64_t totalAddressWakes{0};
    uint64_t totalSymlinkResolves{0};
    uint64_t totalHandleCompares{0};
    uint64_t totalMakePermanent{0};
    uint64_t totalMakeTemporary{0};
};
static_assert(sizeof(MicaObFullTelemetry) == 104);

// Authentic Windows x64 User-Mode Synchronization Layouts (binary size match)
struct MicaSrwLock {
    uint64_t ptr{0};
};
static_assert(sizeof(MicaSrwLock) == 8);

struct MicaConditionVariable {
    uint64_t ptr{0};
};
static_assert(sizeof(MicaConditionVariable) == 8);

struct MicaInitOnce {
    uint64_t ptr{0};
};
static_assert(sizeof(MicaInitOnce) == 8);

struct MicaSyncBarrier {
    uint32_t totalThreads{0};
    uint32_t waitingThreads{0};
    uint32_t generation{0};
    uint32_t spinCount{0};
    uint64_t reserved[2]{};
};
static_assert(sizeof(MicaSyncBarrier) == 32);

// ============================================================================
// Milestone 50: Ob & Sync Production-Scale Architecture & Security Telemetry
// ============================================================================

struct MicaObScaleTelemetry {
    uint32_t magic{0x4F423530u}; // 'OB50'
    uint32_t maxObjects{512u};
    uint32_t maxHandlesPerProc{4128u};
    uint32_t activeL1HandlePages{0u};
    uint32_t peakL1HandlePages{0u};
    uint32_t activeSecurityDescriptors{0u};
    uint32_t activeObCallbacks{0u};
    uint32_t callerSessionId{0u};
    uint32_t activeSessionObjects{0u};
    uint32_t reserved{0u};
    uint64_t totalL1PagesAllocated{0ULL};
    uint64_t totalL1PagesFreed{0ULL};
    uint64_t totalAclSets{0ULL};
    uint64_t totalAclChecks{0ULL};
    uint64_t totalAclDenials{0ULL};
    uint64_t totalObPreOpCalls{0ULL};
    uint64_t totalObPostOpCalls{0ULL};
    uint64_t totalObAccessStrips{0ULL};
};
static_assert(sizeof(MicaObScaleTelemetry) == 104);

} // namespace micant::abi
